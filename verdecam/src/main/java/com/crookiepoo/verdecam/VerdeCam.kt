package com.crookiepoo.verdecam

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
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
    val gray = AtomicReference<ByteArray?>(null) // 128x96 luma for node server compute
    @Volatile var grayAt = 0L
    @Volatile var frameAt = 0L
    @Volatile var status = "starting"
    @Volatile var restarts = 0
    @Volatile var mode = "balanced"
    @Volatile var fps = 0.0
    @Volatile var dropped = 0L
    @Volatile var captured = 0L
    @Volatile var tempC = 0.0
    @Volatile var throttled = false
    @Volatile var lockAeAf = false
    fun preset(): Triple<Int,Int,Int> = when(mode){ "boost"->Triple(640,55,15); "quality"->Triple(1280,85,5); else->Triple(960,70,10) }
    fun effectiveFps(): Int { var f=preset().third; if(tempC>=44) f=minOf(f,3) else if(tempC>=42) f=minOf(f,5) else if(tempC>=40) f=minOf(f,8); throttled=f<preset().third; return f }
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
    private val handlerThread = HandlerThread("verdecam", Process.THREAD_PRIORITY_URGENT_DISPLAY).apply { start() }
    private var wakeLock: PowerManager.WakeLock? = null
    @Volatile private var lastAccepted = 0L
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
        CamState.mode = getSharedPreferences("verdecam", MODE_PRIVATE).getString("mode", "balanced") ?: "balanced"
        try { val pm=getSystemService(PowerManager::class.java); wakeLock=pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"verdecam:stream").apply{ setReferenceCounted(false); acquire(6*60*60*1000L) } } catch(e:Exception){}
        if (!running) {
            running = true
            bg.execute { httpLoop() }
            bg.execute { watchdogLoop() }
            bg.execute { grayLoop() }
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
            val maxW = CamState.preset().first
            val size = sizes.filter { it.width <= maxW }
                .maxByOrNull { it.width * it.height } ?: sizes.minByOrNull { it.width * it.height }
            val r = ImageReader.newInstance(size?.width ?: 640, size?.height ?: 480, ImageFormat.JPEG, 2); reader = r
            r.setOnImageAvailableListener({ rd ->
                var img: android.media.Image? = null
                try {
                    img = rd.acquireLatestImage() ?: return@setOnImageAvailableListener
                    val now = System.currentTimeMillis()
                    // Latest-frame only, no backlog: drop frames above target fps.
                    if (lastAccepted != 0L && now - lastAccepted < 1000L / CamState.effectiveFps()) { CamState.dropped++; return@setOnImageAvailableListener }
                    val buf = img.planes[0].buffer
                    if (buf.remaining() !in 1024..1_500_000) { CamState.dropped++; return@setOnImageAvailableListener }
                    val bytes = ByteArray(buf.remaining()); buf.get(bytes)
                    if (bytes.size > 1000) {
                        val dt = if (lastAccepted==0L) 0 else now-lastAccepted
                        if (dt>0) CamState.fps = CamState.fps*0.7 + (1000.0/dt)*0.3
                        lastAccepted = now; CamState.captured++
                        CamState.jpeg.set(bytes); CamState.frameAt = now; CamState.status = "live ${CamState.mode}" + if(CamState.throttled) " throttled" else ""
                    }
                } catch (e: Throwable) { Log.w("VerdeCam", "frame: ${e.message}") }
                finally { try { img?.close() } catch (e: Throwable) {} }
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
                                req.set(CaptureRequest.JPEG_QUALITY, CamState.preset().second.toByte())
                                req.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                                req.set(CaptureRequest.CONTROL_AE_LOCK, CamState.lockAeAf)
                                try { req.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, android.util.Range(CamState.effectiveFps(), CamState.effectiveFps())) } catch(e:Exception){}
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


    // Tiny luma feed for node compute: sampled decode of latest JPEG (cheap),
    // all motion/scene math happens server-side in Termux Python.
    private fun grayLoop() {
        var lastFrame = 0L
        while (running) {
            try {
                val jpg = CamState.jpeg.get(); val at = CamState.frameAt
                if (jpg != null && at != 0L && at != lastFrame) {
                    lastFrame = at
                    val opts = BitmapFactory.Options().apply { inSampleSize = 4; inPreferredConfig = android.graphics.Bitmap.Config.RGB_565 }
                    val bmp = BitmapFactory.decodeByteArray(jpg, 0, jpg.size, opts)
                    if (bmp != null) {
                        val w = 128; val h = 96; val out = ByteArray(w * h)
                        for (y in 0 until h) {
                            val sy = (y * bmp.height / h).coerceIn(0, bmp.height - 1)
                            for (x in 0 until w) {
                                val sx = (x * bmp.width / w).coerceIn(0, bmp.width - 1)
                                val c = bmp.getPixel(sx, sy)
                                val lum = (0.299 * android.graphics.Color.red(c) + 0.587 * android.graphics.Color.green(c) + 0.114 * android.graphics.Color.blue(c)).toInt().coerceIn(0,255)
                                out[y * w + x] = lum.toByte()
                            }
                        }
                        CamState.gray.set(out); CamState.grayAt = at
                        try { bmp.recycle() } catch (e: Throwable) {}
                    }
                }
            } catch (e: Throwable) { Log.w("VerdeCam", "gray: ${e.message}") }
            try { Thread.sleep(400) } catch (e: InterruptedException) { return }
        }
    }

    private fun watchdogLoop() {
        while (running) {
            Thread.sleep(5000)
            try { val bi=registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)); CamState.tempC=(bi?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,0)?:0)/10.0 } catch(e:Exception){}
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
            sock.soTimeout = 10000; sock.tcpNoDelay = true; try{sock.sendBufferSize=262144}catch(e:Exception){}
            val readerIn = BufferedReader(InputStreamReader(sock.getInputStream()))
            val line = readerIn.readLine() ?: return
            val path = line.split(" ").getOrNull(1) ?: "/"
            val out = sock.getOutputStream()
            when {
                path.startsWith("/health") -> {
                    val age = CamState.frameAgeS()
                    val body = org.json.JSONObject().put("ok", age in 0..20).put("frame_age_s", age)
                        .put("frame_age_ms", if(CamState.frameAt==0L)-1 else System.currentTimeMillis()-CamState.frameAt)
                        .put("mode", CamState.mode).put("fps", Math.round(CamState.fps*10)/10.0).put("target_fps", CamState.effectiveFps())
                        .put("frame_bytes", CamState.jpeg.get()?.size ?: 0).put("dropped", CamState.dropped).put("captured", CamState.captured)
                        .put("temp_c", CamState.tempC).put("throttled", CamState.throttled).put("lock_ae_af", CamState.lockAeAf)
                        .put("status", CamState.status).put("restarts", CamState.restarts).put("gray_age_ms", if(CamState.grayAt==0L)-1 else System.currentTimeMillis()-CamState.grayAt).put("gray_w",128).put("gray_h",96).toString()
                    respond(out, 200, "application/json", body.toByteArray())
                }
                path.startsWith("/mode") -> {
                    val m = path.substringAfter("mode=","").substringBefore("&").lowercase()
                    if (m in listOf("boost","balanced","quality")) { CamState.mode=m; getSharedPreferences("verdecam", MODE_PRIVATE).edit().putString("mode",m).apply(); reopenCamera("mode $m") }
                    if (path.contains("lock=1")) { CamState.lockAeAf=true; reopenCamera("ae/af lock") }
                    if (path.contains("lock=0")) { CamState.lockAeAf=false; reopenCamera("ae/af unlock") }
                    respond(out, 200, "application/json", org.json.JSONObject().put("ok",true).put("mode",CamState.mode).put("target_fps",CamState.effectiveFps()).put("lock_ae_af",CamState.lockAeAf).toString().toByteArray())
                }
                path.startsWith("/gray") -> {
                    val g = CamState.gray.get()
                    if (g == null) respond(out, 503, "application/json", org.json.JSONObject().put("error", "no gray frame yet").toString().toByteArray())
                    else {
                        out.write("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: ${g.size}\r\nX-Gray-Width: 128\r\nX-Gray-Height: 96\r\nX-Frame-Ts: ${CamState.grayAt}\r\nCache-Control: no-store\r\n\r\n".toByteArray())
                        out.write(g); out.flush()
                    }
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
                            out.write("--verdecamframe\r\nContent-Type: image/jpeg\r\nContent-Length: ${jpg.size}\r\nX-Frame-Ts: ${CamState.frameAt}\r\n\r\n".toByteArray())
                            out.write(jpg); out.write("\r\n".toByteArray()); out.flush()
                        }
                        Thread.sleep(12)
                    }
                }
                else -> respond(out, 404, "application/json", """{"error":"not found"}""".toByteArray())
            }
        } catch (e: Throwable) { /* client went away */ }
        finally { try { sock.close() } catch (e: Throwable) {} }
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
        try{wakeLock?.release()}catch(e:Exception){}; bg.shutdownNow(); handlerThread.quitSafely(); super.onDestroy()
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
