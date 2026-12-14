package com.crookiepoo.verdeportal

import android.app.*
import android.content.*
import android.os.*
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import java.io.*
import java.net.*
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

object Allowlist {
    // Samsung Galaxy A42 only. IP is a hint; token (same NODE_TOKEN as verde node) is the proof.
    val IPS = setOf("192.168.4.28", "100.68.211.98", "127.0.0.1", "::1")
    fun isAllowed(ip: String) = ip in IPS
}

object Motion {
    fun diffScore(a: ByteArray, b: ByteArray): Double {
        val n = minOf(a.size, b.size); if (n == 0) return 0.0
        var changed = 0; var i = 0
        while (i < n) { if (kotlin.math.abs((a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)) > 25) changed++; i += 4 }
        val sampled = (n + 3) / 4; return if (sampled == 0) 0.0 else changed.toDouble() / sampled
    }
}

object FrameStore {
    @Volatile var jpeg: ByteArray? = null
    @Volatile var ts: Long = 0
    @Volatile var motion: Double = 0.0
    @Volatile var motionEvents: Int = 0
    @Volatile var lastMotion: Long = 0
    @Volatile var running: Boolean = false
    @Volatile var clients: Int = 0
    val events = CopyOnWriteArrayList<String>()
    fun log(kind: String, detail: String) {
        val t = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        events.add(0, "$t $kind $detail"); while (events.size > 100) events.removeAt(events.size - 1)
    }
}

class CamService : Service() {
    private var server: ServerSocket? = null
    @Volatile private var alive = false
    private var wake: PowerManager.WakeLock? = null
    private var lastAlert = 0L

    override fun onBind(intent: Intent?) = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("cam", "VerdePortalCamera", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java).putExtra("cam_mode", true), PendingIntent.FLAG_IMMUTABLE)
        val n = NotificationCompat.Builder(this, "cam")
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setContentTitle("Verde Portal CAMERA LIVE — Samsung only")
            .setContentText("Camera server :8789 · household camera in use")
            .setContentIntent(open).setOngoing(true).build()
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(7, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA)
            else startForeground(7, n)
        } catch (e: Exception) { FrameStore.log("ERROR", "FGS camera start: ${e.message}") }
        wake = (getSystemService(POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "verdecam:server").apply { acquire(12 * 3600 * 1000L) }
        alive = true; FrameStore.running = true
        thread(name = "cam-server") { serve() }
        FrameStore.log("START", "server :8789")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_STICKY

    override fun onDestroy() {
        alive = false; FrameStore.running = false
        try { server?.close() } catch (e: Exception) {}
        try { if (wake?.isHeld == true) wake?.release() } catch (e: Exception) {}
        FrameStore.log("STOP", "server")
        super.onDestroy()
    }

    private fun token(): String =
        getSharedPreferences("verde", MODE_PRIVATE).getString("cam_token", "") ?: ""

    private fun alert(title: String, body: String) {
        val now = System.currentTimeMillis(); if (now - lastAlert < 60_000) return; lastAlert = now
        thread {
            try {
                val c = URL("http://192.168.4.28:8787/tv-event").openConnection() as HttpURLConnection
                c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 3000; c.readTimeout = 3000
                c.setRequestProperty("Content-Type", "application/json")
                val payload = JSONObject().put("device", "VerdePortalCamera").put("type", "intrusion")
                    .put("title", "$title — $body").put("ts", now / 1000).toString()
                c.outputStream.use { it.write(payload.toByteArray()) }
                c.responseCode
            } catch (e: Exception) {}
        }
    }

    private fun serve() {
        thread(name = "cam-watchdog") {
            var staleLogged = false
            while (alive) {
                Thread.sleep(5000)
                val age = if (FrameStore.ts == 0L) -1 else System.currentTimeMillis() - FrameStore.ts
                if (age > 12000 && !staleLogged) { staleLogged = true; FrameStore.log("WATCHDOG", "frame stale ${age}ms - camera screen auto-restarts capture"); alert("Verde camera stale", "no frame ${age}ms, self-healing restart") }
                if (age in 0..12000) staleLogged = false
            }
        }
        while (alive) try {
            server = ServerSocket().apply { reuseAddress = true; bind(java.net.InetSocketAddress(8789)) }
            while (alive) {
                val s = try { server!!.accept() } catch (e: Exception) { break }
                thread { handle(s) }
            }
        } catch (e: Exception) { FrameStore.log("ERROR", "bind ${e.message} retry 5s"); Thread.sleep(5000) }
    }

    private fun handle(s: Socket) {
        try {
            s.soTimeout = 15000
            val ip = s.inetAddress.hostAddress ?: "?"
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            val line = reader.readLine() ?: return
            val parts = line.split(" "); if (parts.size < 2) return
            val target = parts[1]
            var headerToken = ""
            while (true) {
                val h = reader.readLine() ?: break; if (h.isEmpty()) break
                if (h.lowercase().startsWith("x-cam-token:")) headerToken = h.substringAfter(":").trim()
                if (h.lowercase().startsWith("x-node-token:")) headerToken = h.substringAfter(":").trim()
            }
            val path = target.substringBefore("?")
            val qToken = target.substringAfter("token=", "").substringBefore("&")
            val out = s.getOutputStream()
            if (path == "/health") { reply(out, 200, "application/json", """{"ok":true,"app":"VerdePortalCamera","port":8789,"running":${FrameStore.running}}""".toByteArray()); return }
            if (!Allowlist.isAllowed(ip)) {
                FrameStore.log("INTRUSION", "$ip $path DENIED")
                alert("VerdeCam intrusion", "$ip tried $path — denied, Samsung only")
                reply(out, 403, "text/plain", "Samsung only.".toByteArray()); return
            }
            val tok = token()
            if (tok.isNotEmpty() && headerToken != tok && qToken != tok && ip != "127.0.0.1") {
                FrameStore.log("AUTH_FAIL", "$ip $path bad token")
                alert("VerdeCam auth fail", "$ip bad token on $path")
                reply(out, 401, "text/plain", "Token required (X-Cam-Token).".toByteArray()); return
            }
            when (path) {
                "/" -> reply(out, 200, "text/html", viewer().toByteArray())
                "/status" -> reply(out, 200, "application/json", statusJson().toByteArray())
                "/snapshot.jpg", "/snapshot" -> {
                    val j = FrameStore.jpeg
                    if (j == null) reply(out, 503, "text/plain", "No frame yet — tap START on verde.".toByteArray())
                    else reply(out, 200, "image/jpeg", j)
                }
                "/stream.mjpg", "/stream" -> stream(out)
                else -> reply(out, 404, "text/plain", "Not found".toByteArray())
            }
        } catch (e: Exception) {
        } finally { try { s.close() } catch (e: Exception) {} }
    }

    private fun statusJson(): String = JSONObject()
        .put("app", "VerdePortalCamera").put("version", "1.7.0").put("running", FrameStore.running)
        .put("frame_age_ms", if (FrameStore.ts == 0L) -1 else System.currentTimeMillis() - FrameStore.ts)
        .put("motion", FrameStore.motion).put("motion_events", FrameStore.motionEvents)
        .put("last_motion", FrameStore.lastMotion).put("clients", FrameStore.clients)
        .put("events", org.json.JSONArray(FrameStore.events.take(20))).toString()

    private fun viewer(): String = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>VerdeCam</title>
<style>body{background:#050807;color:#3dffa8;font-family:system-ui;margin:0;text-align:center}img{width:100%;max-height:85vh;object-fit:contain}h1{font-size:22px}</style></head>
<body><h1>● VerdeCam — Samsung only</h1><img src='/stream.mjpg'><p>Household camera · no microphone</p></body></html>"""

    private fun stream(out: OutputStream) {
        FrameStore.clients++
        try {
            out.write("HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=frame\r\nCache-Control: no-cache\r\n\r\n".toByteArray())
            var last = 0L
            while (alive) {
                val j = FrameStore.jpeg; val t = FrameStore.ts
                if (j != null && t != last) {
                    last = t
                    out.write("--frame\r\nContent-Type: image/jpeg\r\nContent-Length: ${j.size}\r\nX-Frame-Ts: $t\r\n\r\n".toByteArray())
                    out.write(j); out.write("\r\n".toByteArray()); out.flush()
                } else Thread.sleep(12)
            }
        } catch (e: Exception) {
        } finally { FrameStore.clients-- }
    }

    private fun reply(out: OutputStream, code: Int, type: String, body: ByteArray) {
        val reason = when (code) { 200 -> "OK"; 401 -> "Unauthorized"; 403 -> "Forbidden"; 404 -> "Not Found"; else -> "Unavailable" }
        out.write("HTTP/1.1 $code $reason\r\nContent-Type: $type\r\nContent-Length: ${body.size}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n".toByteArray())
        out.write(body); out.flush()
    }
}

class CamBootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        // Android 14 blocks camera FGS from boot; post tap-to-start notification (honest limit).
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("cam", "VerdePortalCamera", NotificationManager.IMPORTANCE_DEFAULT))
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).putExtra("cam_mode", true), PendingIntent.FLAG_IMMUTABLE)
        nm.notify(8, NotificationCompat.Builder(ctx, "cam")
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setContentTitle("Verde Portal camera — tap to restart camera")
            .setContentText("Verde rebooted. One tap resumes Samsung-only stream.")
            .setContentIntent(open).setAutoCancel(true).build())
    }
}
