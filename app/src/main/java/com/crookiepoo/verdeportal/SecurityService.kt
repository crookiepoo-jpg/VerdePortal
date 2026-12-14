package com.crookiepoo.verdeportal

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import kotlinx.coroutines.*
import org.json.JSONObject

/** Immediate intrusion alerts: polls verde /security/events (no cloud/FCM). Samsung-only guard. */
class AlertService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("verde_guard", "Verde intrusion guard", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel("verde_intrusion", "INTRUSION ALERTS", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Unknown device / ADB / portal attempts on TV, verde, portal"
            enableVibration(true)
        })
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val fg = Notification.Builder(this, "verde_guard")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Verde Guard active")
            .setContentText("Samsung-only · watching ADB / portal / TV intrusion attempts")
            .setContentIntent(open).setOngoing(true).build()
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(41, fg, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            else startForeground(41, fg)
        } catch (e: Throwable) { /* FGS-from-boot restrictions: poll loop still runs while process lives */ }
        if (job?.isActive != true) job = scope.launch { pollLoop(nm, open) }
        return START_STICKY
    }
    private suspend fun pollLoop(nm: NotificationManager, open: PendingIntent) {
        val store = Store(this)
        val prefs = getSharedPreferences("verde", Context.MODE_PRIVATE)
        var cookie: String? = null; var base: String? = null
        while (currentCoroutineContext().isActive) {
            try {
                if (cookie == null || base == null) {
                    for (b in Endpoints.ALL) {
                        try {
                            val ch = http("GET", "$b/handshake/challenge?device_id=${store.deviceId}", timeout = 3500)
                            if (ch.code != 200) continue
                            val cj = JSONObject(ch.body); val nonce = cj.getString("nonce"); val sid = cj.getString("server_id")
                            val pub = store.rsaPublic()
                            val mod = canonB64(pub.modulus); val exp = canonB64(pub.publicExponent)
                            val body = JSONObject().put("device_id", store.deviceId).put("name", "Galaxy A42 Verde Portal")
                                .put("pubkey_mod", mod).put("pubkey_exp", exp).put("nonce", nonce)
                                .put("signature", store.sign("$nonce.${store.deviceId}.$sid"))
                            val r = http("POST", "$b/handshake", json = body.toString(), timeout = 3500)
                            if (r.code == 200 && r.cookie != null) { cookie = r.cookie; base = b; break }
                        } catch (e: Exception) { }
                    }
                }
                val b = base; val ck = cookie
                if (b != null && ck != null) {
                    val r = http("GET", "$b/security/events", ck, timeout = 5000)
                    if (r.code == 401 || r.code == 403) { cookie = null; base = null }
                    else if (r.code == 200) {
                        val evs = JSONObject(r.body).optJSONArray("events")
                        val seen = (prefs.getStringSet("seen_intrusions", emptySet()) ?: emptySet()).toMutableSet()
                        if (evs != null) for (i in 0 until evs.length()) {
                            val e = evs.optJSONObject(i) ?: continue
                            val id = e.optString("id"); val sev = e.optString("severity")
                            if (e.optBoolean("acked") || id in seen) continue
                            seen.add(id)
                            if (sev == "critical" || sev == "high") {
                                val n = Notification.Builder(this, "verde_intrusion")
                                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                                    .setContentTitle("INTRUSION ${sev.uppercase()}: ${e.optString("kind")}")
                                    .setContentText("${e.optString("ip")} — ${e.optString("detail")}")
                                    .setStyle(Notification.BigTextStyle().bigText("${e.optString("ip")} — ${e.optString("detail")}"))
                                    .setContentIntent(open).setAutoCancel(true)
                                    .setPriority(Notification.PRIORITY_HIGH).setCategory(Notification.CATEGORY_ALARM).build()
                                nm.notify(id.hashCode(), n)
                            }
                        }
                        prefs.edit().putStringSet("seen_intrusions", seen.toList().takeLast(200).toSet()).apply()
                    }
                }
            } catch (e: CancellationException) { throw e } catch (e: Throwable) { }
            delay(15000)
        }
    }
    override fun onDestroy() { job?.cancel(); scope.cancel(); super.onDestroy() }
    companion object {
        fun start(ctx: Context) {
            try {
                val i = Intent(ctx, AlertService::class.java)
                if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
            } catch (e: Exception) { }
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED) AlertService.start(ctx)
    }
}
