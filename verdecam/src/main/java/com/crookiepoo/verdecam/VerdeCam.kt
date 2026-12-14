package com.crookiepoo.verdecam

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.ImageFormat
import android.hardware.camera2.*
import android.media.ImageReader
import android.os.*
import android.util.Log
import android.view.Surface
import android.widget.TextView
import java.io.*
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

/** VerdeCam: camera app on verde. Binds 127.0.0.1:8081 ONLY — the node proxies
 *  /camera/ endpoints to it after Samsung session+allowlist auth, so the camera is never
 *  directly reachable from LAN/tailnet. Self-healing: START_STICKY foreground
 *  service, camera reopen on error/disconnect/stale frame, HTTP server restart
 *  loop, boot receiver, node watchdog relaunches this activity if health fails. */
object CamState {
    val jpeg = AtomicReference<ByteArray?>(null)
    @Volatile var frameAt = 0L
    @Volatile var status = "starting"
    @Volatile var restarts = 0
    fun frameAgeS(): Long = if (frameAt == 0L) -1 else (System.currentTimeMillis() - frameAt) / 1000
}

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val tv = TextView(this); tv.textSize = 20f; tv.setPadding(48, 48, 48, 48)
        tv.text = "VERDECAM\n\nCamera service for Verde Portal.\nLocalhost only — Samsung portal proxies it.\n\nStatus: ${CamState.status}\nFrame age: ${CamState.frameAgeS()}s"
        setContentView(tv)
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.CAMERA), 1)
        CamService.start(this)
    }
    override fun onRequestPermissionsResult(rc: Int, perms: Array<out String>, grants: IntArray) {
        super.onRequestPermissionsResult(rc, perms, grants); CamService.start(this)
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED) {
            // Camera FGS from boot is restricted on new Android; activity launch is
            // best-effort, node watchdog + master script are the reliable relaunchers.
            try { ctx.startActivity(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (e: Exception) {}
            CamService.start(ctx)
        }
    }
}

class CamService : Service() {
    private val bg = Executors.newCachedThreadPool()
    private var reader: ImageReader? = null
    private var camera: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    @Volatile private var running = false
    @Volatile private var opening = false
    @Volatile private var reopenPending = false
    @Volatile private var serverSock: ServerSocket? = null
    private val handlerThread = HandlerThread("verdecam").apply { start() }
    private val handler = Handler(handlerThread.looper)

    override fun onBind(intent: Intent?) = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("verdecam", "VerdeCam", NotificationManager.IMPORTANCE_LOW))
        val n = Notification.Builder(this, "verdecam").setSmallIcon(android.R.drawable.presence_video_online)
            .setContentTitle("VerdeCam live").setContentText("Samsung portal only · localhost camera service")
            .setOngoing(true).build()
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(42, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA)
            else startForeground(42, n)
        } catch (e: Exception) { Log.w("VerdeCam", "FGS start: ${e.message}") }
        if (!running) {
            running = true
            bg.execute { httpLoop() }
            bg.execute { watchdogLoop() }
            openCamera()
        } else if (CamState.frameAgeS() > 15) reopenCamera("stale on restart intent")
        return START_STICKY
    }

    private fun openCamera() {
        if (opening) return  // watchdog + error callbacks must not stack camera opens
        opening = true
        try { openCameraInner() } finally { opening = false }
    }
    private fun openCameraInner() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            CamState.status = "camera permission missing (master script grants via ADB)"; return
        }
        try {
            val mgr = getSystemService(CameraManager::class.java)
            val id = mgr.cameraIdList.firstOrNull {
                mgr.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: mgr.cameraIdList.firstOrNull() ?: run { CamState.status = "no camera found"; return }
            try { session?.close() } catch (e: Exception) {}
            try { camera?.close() } catch (e: Exception) {}
            session = null; camera = null
            reader?.close()
            // Pick a supported JPEG size (1280x720 unsupported on some phones = configure-fail loop)
            val sizes = mgr.getCameraCharacteristics(id)
                .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                ?.getOutputSizes(ImageFormat.JPEG)?.toList() ?: emptyList()
            val size = sizes.filter { it.width <= 1280 && it.height <= 720 }
                .maxByOrNull { it.width * it.height } ?: sizes.minByOrNull { it.width * it.height }
            val r = ImageReader.newInstance(size?.width ?: 640, size?.height ?: 480, ImageFormat.JPEG, 3); reader = r
            r.setOnImageAvailableListener({ rd ->
                try {
                    val img = rd.acquireLatestImage() ?: return@setOnImageAvailableListener
                    val buf = img.planes[0].buffer; val bytes = ByteArray(buf.remaining()); buf.get(bytes)
                    img.close()
                    if (bytes.size > 1000) { CamState.jpeg.set(bytes); CamState.frameAt = System.currentTimeMillis(); CamState.status = "live" }
                } catch (e: Exception) { Log.w("VerdeCam", "frame: ${e.message}") }
            }, handler)
            mgr.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(dev: CameraDevice) {
                    camera = dev
                    try {
                        @Suppress("DEPRECATION")
                        dev.createCaptureSession(listOf(r.surface), object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(s: CameraCaptureSession) {
                                session = s
                                val req = dev.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                                req.addTarget(r.surface)
                                req.set(CaptureRequest.JPEG_QUALITY, 80.toByte())
                                req.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                                s.setRepeatingRequest(req.build(), null, handler)
                                CamState.status = "live"
                            }
                            override fun onConfigureFailed(s: CameraCaptureSession) { reopenCamera("session configure failed") }
                        }, handler)
                    } catch (e: Exception) { reopenCamera("session: ${e.message}") }
                }
                override fun onDisconnected(dev: CameraDevice) { dev.close(); reopenCamera("disconnected") }
                override fun onError(dev: CameraDevice, err: Int) { dev.close(); reopenCamera("camera error $err") }
            }, handler)
        } catch (e: Exception) { CamState.status = "open failed: ${e.message}"; scheduleReopen() }
    }

    private fun reopenCamera(why: String) {
        CamState.status = "reopening ($why)"; CamState.restarts++
        try { session?.close() } catch (e: Exception) {}
        try { camera?.close() } catch (e: Exception) {}
        session = null; camera = null; scheduleReopen()
    }
    private fun scheduleReopen() {
        if (reopenPending) return
        reopenPending = true
        handler.postDelayed({ reopenPending = false; if (running) openCamera() }, 3000)
    }

    private fun watchdogLoop() {
        while (running) {
            Thread.sleep(10000)
            val age = CamState.frameAgeS()
            if (age > 20) reopenCamera("stale frame ${age}s")
        }
    }

    private fun httpLoop() {
        while (running) {
            try {
                ServerSocket(8081, 8, InetAddress.getByName("127.0.0.1")).also { serverSock = it }.use { server ->
                    Log.i("VerdeCam", "listening 127.0.0.1:8081")
                    while (running) {
                        val sock = server.accept()
                        bg.execute { handle(sock) }
                    }
                }
            } catch (e: Exception) {
                CamState.status = "http restart: ${e.message}"; Thread.sleep(3000)
            }
        }
    }

    private fun handle(sock: Socket) {
        try {
            sock.soTimeout = 10000
            val readerIn = BufferedReader(InputStreamReader(sock.getInputStream()))
            val line = readerIn.readLine() ?: return
            val path = line.split(" ").getOrNull(1) ?: "/"
            val out = sock.getOutputStream()
            when {
                path.startsWith("/health") -> {
                    val age = CamState.frameAgeS()
                    val body = org.json.JSONObject().put("ok", age in 0..20).put("frame_age_s", age)
                        .put("status", CamState.status).put("restarts", CamState.restarts).toString()
                    respond(out, 200, "application/json", body.toByteArray())
                }
                path.startsWith("/snapshot") -> {
                    val jpg = CamState.jpeg.get()
                    if (jpg == null) respond(out, 503, "application/json", org.json.JSONObject().put("error", "no frame yet").put("status", CamState.status).toString().toByteArray())
                    else respond(out, 200, "image/jpeg", jpg)
                }
                path.startsWith("/stream") -> {
                    out.write("HTTP/1.0 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=verdecamframe\r\nCache-Control: no-store\r\n\r\n".toByteArray())
                    var last = 0L
                    while (running && !sock.isClosed) {
                        val jpg = CamState.jpeg.get()
                        if (jpg != null && CamState.frameAt != last) {
                            last = CamState.frameAt
                            out.write("--verdecamframe\r\nContent-Type: image/jpeg\r\nContent-Length: ${jpg.size}\r\n\r\n".toByteArray())
                            out.write(jpg); out.write("\r\n".toByteArray()); out.flush()
                        }
                        Thread.sleep(400)
                    }
                }
                else -> respond(out, 404, "application/json", """{"error":"not found"}""".toByteArray())
            }
        } catch (e: Exception) { /* client went away */ }
        finally { try { sock.close() } catch (e: Exception) {} }
    }

    private fun respond(out: OutputStream, code: Int, ctype: String, body: ByteArray) {
        val reason = when (code) { 200 -> "OK"; 404 -> "Not Found"; 503 -> "Unavailable"; else -> "Error" }
        out.write("HTTP/1.0 $code $reason\r\nContent-Type: $ctype\r\nContent-Length: ${body.size}\r\nCache-Control: no-store\r\n\r\n".toByteArray())
        out.write(body); out.flush()
    }

    override fun onDestroy() {
        running = false
        try { serverSock?.close() } catch (e: Exception) {}
        try { session?.close(); camera?.close(); reader?.close() } catch (e: Exception) {}
        bg.shutdownNow(); handlerThread.quitSafely(); super.onDestroy()
    }

    companion object {
        fun start(ctx: Context) {
            try {
                val i = Intent(ctx, CamService::class.java)
                if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
            } catch (e: Exception) { Log.w("VerdeCam", "start: ${e.message}") }
        }
    }
}
