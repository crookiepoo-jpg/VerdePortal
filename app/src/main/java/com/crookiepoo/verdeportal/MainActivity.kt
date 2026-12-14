package com.crookiepoo.verdeportal

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.*
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object Endpoints {
    val ALL = listOf("http://192.168.4.26:8788", "http://100.86.112.88:8788") // LAN first at home, tailnet when away
    fun label(base: String) = if (base.contains("100.86")) "TAILNET / VPN" else "HOME LAN"
}
/** Canonical unsigned big-endian Base64: strip BigInteger sign byte so encoding never varies. */
fun canonB64(v: java.math.BigInteger): String {
    var b = v.toByteArray(); while (b.size > 1 && b[0].toInt() == 0) b = b.copyOfRange(1, b.size)
    return java.util.Base64.getEncoder().encodeToString(b)
}
fun tokenLooksValid(t: String?): Boolean {
    val v = t?.trim() ?: return false
    return v.length in 32..160 && v.none { it.isWhitespace() } && v.all { it.isLetterOrDigit() || it in "-_+/=" }
}
fun errText(e: Throwable): String = (e.javaClass.simpleName + ": " + (e.message ?: "no detail")).take(180)
class HandshakeDenied(val code: String, msg: String) : Exception(msg)
fun hmacHex(key: String, msg: String): String {
    val mac = Mac.getInstance("HmacSHA256"); mac.init(SecretKeySpec(key.toByteArray(), "HmacSHA256"))
    return mac.doFinal(msg.toByteArray()).joinToString("") { "%02x".format(it) }
}

class Store(ctx: Context) {
    private val p = ctx.getSharedPreferences("verde", Context.MODE_PRIVATE)
    private var cachedId: String? = null
    val deviceId: String get() = cachedId ?: (p.getString("device_id", null) ?: UUID.randomUUID().toString().also {
        p.edit().putString("device_id", it).commit()  // commit, not apply: id must survive process death/reinstall-update
    }).also { cachedId = it }
    fun newDeviceId(): String { val id = UUID.randomUUID().toString(); p.edit().putString("device_id", id).commit(); cachedId = id; return id }
    fun resetIdentity() { // revoked device or dead Keystore key: fresh id + fresh RSA key, then re-pair
        try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("verde_device") } catch (e: Exception) {}
        clearPairing(); newDeviceId()
    }
    var fingerprint: String? get() = p.getString("fingerprint", null); set(v) = p.edit().putString("fingerprint", v).apply()
    var paired: Boolean get() = p.getBoolean("paired", false); set(v) = p.edit().putBoolean("paired", v).apply()
    fun saveToken(token: String) {
        val key = aesKey(); val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key)
        val ct = c.doFinal(token.toByteArray())
        p.edit().putString("tok_iv", java.util.Base64.getEncoder().encodeToString(c.iv))
            .putString("tok_ct", java.util.Base64.getEncoder().encodeToString(ct)).commit()  // commit: token must survive process death
    }
    fun token(): String? = try {
        val iv = java.util.Base64.getDecoder().decode(p.getString("tok_iv", null) ?: return null)
        val ct = java.util.Base64.getDecoder().decode(p.getString("tok_ct", null) ?: return null)
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(128, iv))
        String(c.doFinal(ct))
    } catch (e: Exception) { null }
    fun hasToken(): Boolean = p.getString("tok_ct", null) != null
    fun clearPairing() { p.edit().remove("tok_iv").remove("tok_ct").remove("fingerprint").putBoolean("paired", false).commit() }
    // v1.8.4 crash guard: repeated crashes / stream failures -> snapshot-only safe mode
    var safeMode: Boolean get() = p.getBoolean("safe_mode", false); set(v) { p.edit().putBoolean("safe_mode", v).commit() }
    val crashCount: Int get() = p.getInt("crash_count", 0)
    fun noteCrash() {
        val now = System.currentTimeMillis(); val last = p.getLong("last_crash", 0)
        val n = if (now - last < 10 * 60_000) crashCount + 1 else 1
        p.edit().putInt("crash_count", n).putLong("last_crash", now)
            .putBoolean("safe_mode", n >= 2 || safeMode).commit()
    }
    fun clearAll() { // verdeportal://connect?clear=1&token=... self-clear (pm clear is blocked for Termux)
        p.edit().clear().commit(); cachedId = null
        try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("verde_device") } catch (e: Throwable) {}
        try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("verde_token") } catch (e: Throwable) {}
    }
    private fun aesKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry("verde_token", null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder("verde_token", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return gen.generateKey()
    }
    fun rsaPublic(): RSAPublicKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        ks.getCertificate("verde_device")?.let { return it.publicKey as RSAPublicKey }
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
        gen.initialize(KeyGenParameterSpec.Builder("verde_device", KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1).setKeySize(2048).build())
        return gen.generateKeyPair().public as RSAPublicKey
    }
    fun sign(msg: String): String {
        rsaPublic()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val priv = (ks.getEntry("verde_device", null) as KeyStore.PrivateKeyEntry).privateKey
        val sig = Signature.getInstance("SHA256withRSA"); sig.initSign(priv); sig.update(msg.toByteArray())
        return java.util.Base64.getEncoder().encodeToString(sig.sign())
    }
}

data class Net(val code: Int, val body: String, val cookie: String?)

/** Pure MJPEG validation (unit-tested on JVM): malformed input must never reach allocation/decode. */
object MjpegParser {
    const val MAX_FRAME_BYTES = 1_500_000
    const val MAX_HEADER_BYTES = 2048
    const val MAX_DIMENSION = 4096
    const val MAX_PIXELS = 4_000_000L
    data class Header(val contentLength: Int, val frameTs: Long)
    fun parseHeader(head: String): Header? {
        if (head.length > MAX_HEADER_BYTES) return null
        var len: Int? = null; var ts = 0L; var sawBoundary = false
        for (raw in head.split("\r\n")) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("--")) { sawBoundary = true; continue }
            val idx = line.indexOf(':'); if (idx <= 0) return null
            val name = line.substring(0, idx).trim().lowercase(); val value = line.substring(idx + 1).trim()
            when (name) {
                "content-length" -> {
                    if (len != null) return null
                    if (value.isEmpty() || value.length > 7 || !value.all { it.isDigit() }) return null
                    len = value.toIntOrNull() ?: return null
                }
                "x-frame-ts" -> ts = value.toLongOrNull()?.takeIf { it >= 0 } ?: 0L
                "content-type" -> if (!value.lowercase().startsWith("image/jpeg")) return null
            }
        }
        val n = len ?: return null
        if (!sawBoundary || n !in 1024..MAX_FRAME_BYTES) return null
        return Header(n, ts)
    }
    fun looksLikeJpeg(bytes: ByteArray, len: Int): Boolean =
        len >= 4 && len <= bytes.size &&
        bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte() &&
        bytes[len - 2] == 0xFF.toByte() && bytes[len - 1] == 0xD9.toByte()
    fun dimensionsSafe(w: Int, h: Int): Boolean =
        w in 16..MAX_DIMENSION && h in 16..MAX_DIMENSION && w.toLong() * h.toLong() <= MAX_PIXELS
    fun sampleSize(w: Int, h: Int, maxDim: Int = 1280): Int {
        var sample = 1
        while (w / (sample * 2) >= maxDim || h / (sample * 2) >= maxDim) sample *= 2
        return sample
    }
}

private fun decodeJpegSafe(bytes: ByteArray, len: Int): Bitmap? {
    if (!MjpegParser.looksLikeJpeg(bytes, len)) return null
    return try {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, len, bounds)
        if (!MjpegParser.dimensionsSafe(bounds.outWidth, bounds.outHeight)) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = MjpegParser.sampleSize(bounds.outWidth, bounds.outHeight)
            inPreferredConfig = Bitmap.Config.RGB_565 // half the memory of ARGB_8888
        }
        BitmapFactory.decodeByteArray(bytes, 0, len, opts)
    } catch (e: OutOfMemoryError) { null } catch (e: Throwable) { null }
}

suspend fun http(method: String, url: String, cookie: String? = null, json: String? = null, timeout: Int = 6000): Net = withContext(Dispatchers.IO) {
    val c = URL(url).openConnection() as HttpURLConnection
    try {
        c.requestMethod = method; c.connectTimeout = timeout; c.readTimeout = timeout
        c.setRequestProperty("Accept", "application/json")
        if (cookie != null) c.setRequestProperty("Cookie", cookie)
        if (json != null) { c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(json.toByteArray()) } }
        val code = c.responseCode
        val stream = if (code in 200..399) c.inputStream else c.errorStream
        // Bounded body: a broken/hostile endpoint must not OOM the viewer.
        val body = stream?.use { inp ->
            val buf = ByteArray(8192); val out = java.io.ByteArrayOutputStream(); var total = 0
            while (true) { val n = inp.read(buf); if (n < 0) break; total += n; if (total > 1_000_000) throw Exception("response too large"); out.write(buf, 0, n) }
            out.toString("UTF-8")
        } ?: ""
        val setCookie = c.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(";")
        Net(code, body, setCookie)
    } finally { try { c.disconnect() } catch (e: Throwable) {} }
}

suspend fun httpBitmap(url: String, cookie: String): Bitmap? = withContext(Dispatchers.IO) {
    val c = URL(url).openConnection() as HttpURLConnection
    try {
        c.connectTimeout = 5000; c.readTimeout = 8000; c.setRequestProperty("Cookie", cookie)
        c.setRequestProperty("Cache-Control", "no-cache")
        if (c.responseCode != 200) return@withContext null
        if (c.contentLength > MjpegParser.MAX_FRAME_BYTES) return@withContext null
        val bytes = ByteArray(MjpegParser.MAX_FRAME_BYTES); var off = 0
        c.inputStream.use { inp ->
            while (off < bytes.size) { val n = inp.read(bytes, off, bytes.size - off); if (n < 0) break; off += n }
            if (off == bytes.size && inp.read() >= 0) return@withContext null // oversized snapshot
        }
        decodeJpegSafe(bytes, off)
    } catch (e: CancellationException) { throw e }
      catch (e: Throwable) { null }
    finally { try { c.disconnect() } catch (e: Throwable) {} }
}

// v1.8.4 server compute + logical partition + robust MJPEG: bounded reusable buffer, strict header/JPEG/dimension validation,
// sampled RGB_565 decode, UI delivery throttled, every failure -> reconnect/snapshot, never crash.
suspend fun mjpegStream(base: String, cookie: String, onFrame: (Bitmap, Double, Long) -> Unit) = withContext(Dispatchers.IO) {
    val c = URL("$base/camera/stream").openConnection() as HttpURLConnection
    c.connectTimeout = 5000; c.readTimeout = 10000
    c.setRequestProperty("Cookie", cookie); c.setRequestProperty("Cache-Control", "no-cache")
    var inp: java.io.BufferedInputStream? = null
    try {
        val code = c.responseCode
        if (code != 200) throw Exception("stream HTTP $code")
        val ctype = c.contentType?.lowercase() ?: ""
        if (!ctype.contains("multipart")) throw Exception("stream bad content-type: ${ctype.take(60)}")
        inp = java.io.BufferedInputStream(c.inputStream, 65536)
        val input = inp
        val frame = ByteArray(MjpegParser.MAX_FRAME_BYTES) // allocated once, reused every frame
        var fps = 0.0; var lastRx = 0L; var lastDelivered = 0L; var badFrames = 0
        while (isActive) {
            val head = StringBuilder(256)
            while (true) {
                val b = input.read()
                if (b < 0) throw Exception("stream ended")
                if (b !in 9..126 && b != 10 && b != 13) throw Exception("stream desync: non-ASCII header byte")
                head.append(b.toChar())
                if (head.endsWith("\r\n\r\n")) break
                if (head.length > MjpegParser.MAX_HEADER_BYTES) throw Exception("stream desync: header too large")
            }
            val header = MjpegParser.parseHeader(head.toString())
                ?: throw Exception("stream desync: malformed frame header")
            var off = 0
            while (off < header.contentLength) {
                val n = input.read(frame, off, header.contentLength - off)
                if (n < 0) throw Exception("stream ended mid-frame")
                if (n == 0) continue
                off += n
            }
            val now = System.currentTimeMillis()
            val bmp = decodeJpegSafe(frame, header.contentLength)
            if (bmp == null) {
                badFrames++
                if (badFrames >= 20) throw Exception("stream: 20 malformed frames")
                continue
            }
            badFrames = 0
            if (lastRx > 0) { val inst = 1000.0 / (now - lastRx).coerceAtLeast(1); fps = fps * 0.7 + inst * 0.3 }
            lastRx = now
            // Latest-frame only: cap Compose updates at ~12fps, drop (recycle) intermediates.
            if (now - lastDelivered < 80) { try { bmp.recycle() } catch (e: Throwable) {}; continue }
            lastDelivered = now
            val latency = if (header.frameTs > 0) (now - header.frameTs).coerceIn(0, 60000) else -1L
            try {
                withContext(Dispatchers.Main) { onFrame(bmp, fps, latency) }
            } catch (e: CancellationException) { try { bmp.recycle() } catch (t: Throwable) {}; throw e }
              catch (e: Throwable) { try { bmp.recycle() } catch (t: Throwable) {} }
        }
    } finally {
        try { inp?.close() } catch (e: Throwable) {}
        try { c.disconnect() } catch (e: Throwable) {}
    }
}
data class Ui(
    val phase: String = "STARTING", val base: String = "", val detail: String = "Discovering verde…",
    val fingerprint: String = "", val mismatch: Boolean = false,
    val status: JSONObject? = null, val wifi: JSONObject? = null, val events: List<String> = emptyList(),
    val bitmap: Bitmap? = null, val paired: Boolean = false,
    val secEvents: List<JSONObject> = emptyList(), val secUnacked: Int = 0, val lockdown: Boolean = false, val allowlist: String = "",
    val camFps: Double = 0.0, val camLatencyMs: Long = -1, val camMode: String = "balanced", val camRoute: String = "", val healthCode: Int = 0, val loginCode: Int = 0, val tokenState: String = "checking", val endpointTried: String = "", val compute: JSONObject? = null
)

class MainActivity : ComponentActivity() {
    private var pairToken = mutableStateOf<String?>(null)
    private var camForce = mutableStateOf(false)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // v1.8.4 crash guard: record crash, arm snapshot-only safe mode on repeats,
        // then delegate to the system handler (never swallow into a zombie process).
        try {
            val prev = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { t, e ->
                try { Store(applicationContext).noteCrash() } catch (x: Throwable) {}
                if (prev != null) prev.uncaughtException(t, e) else android.os.Process.killProcess(android.os.Process.myPid())
            }
        } catch (e: Throwable) {}
        try {
            if (intent?.data?.getQueryParameter("clear") == "1") {
                try { Store(this).clearAll() } catch (e: Throwable) {}
            }
            pairToken.value = intent?.data?.getQueryParameter("token") ?: if (intent?.data?.host == "connect") "" else null
            camForce.value = intent?.getBooleanExtra("cam_mode", false) == true
            val camera = try { CamDetect.isCameraDevice(this, camForce.value) } catch (e: Throwable) { false }
            val perms = mutableListOf<String>()
            if (Build.VERSION.SDK_INT >= 33) perms += android.Manifest.permission.POST_NOTIFICATIONS
            if (camera) perms += android.Manifest.permission.CAMERA
            if (perms.isNotEmpty()) try { requestPermissions(perms.toTypedArray(), 7) } catch (e: Throwable) {}
            if (!camera) try { AlertService.start(this) } catch (e: Throwable) {}  // guard on Samsung viewer only
            setContent {
                val cam = try { CamDetect.isCameraDevice(this@MainActivity, camForce.value) } catch (e: Throwable) { false }
                if (cam) CameraScreen() else Portal(pairToken)
            }
        } catch (e: Throwable) {
            // Last-resort safe screen: app must open, never "keeps stopping" loop.
            try { Store(this).safeMode = true } catch (x: Throwable) {}
            val tv = android.widget.TextView(this)
            tv.text = "VERDE PORTAL SAFE MODE\nStartup error contained: " + errText(e) +
                "\nRun: bash ~/downloads/push-all.sh  (force-install + clear + token re-inject)"
            tv.setTextColor(android.graphics.Color.WHITE); tv.setBackgroundColor(android.graphics.Color.BLACK)
            tv.textSize = 16f; tv.setPadding(48, 48, 48, 48)
            setContentView(tv)
        }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent); setIntent(intent)
        if (intent.data?.getQueryParameter("clear") == "1") try { Store(this).clearAll() } catch (e: Throwable) {}
        pairToken.value = intent.data?.getQueryParameter("token") ?: if (intent.data?.host == "connect") "" else null
        if (intent.getBooleanExtra("cam_mode", false)) camForce.value = true
    }
}

val Bg = Color(0xFF050807); val Panel = Color(0xFF0B120E); val Mint = Color(0xFF3DFFB0)
val Dim = Color(0xFF8FA89A); val Amber = Color(0xFFFFB84D); val Red = Color(0xFFFF5A5A); val Line = Color(0xFF1D3328)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Portal(pairToken: MutableState<String?>) {
    val ctx = LocalContext.current
    val store = remember { Store(ctx) }
    var ui by remember { mutableStateOf(Ui(paired = store.paired, fingerprint = store.fingerprint ?: "")) }
    var cookie by remember { mutableStateOf<String?>(null) }
    var paste by remember { mutableStateOf("") }
    var tick by remember { mutableIntStateOf(0) }
    var confirmLock by remember { mutableStateOf(false) }
    var pairing by remember { mutableStateOf(false) }
    var tapCount by remember { mutableIntStateOf(0) }
    var safeMode by remember { mutableStateOf(try { store.safeMode } catch (e: Throwable) { false }) }
    var elapsedSec by remember { mutableIntStateOf(0) }
    var connectJob by remember { mutableStateOf<Job?>(null) }
    val appVersion = remember { try { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "?" } catch (e: Exception) { "?" } }
    val scope = rememberCoroutineScope()

    fun looksLikeToken(t: String?): Boolean = tokenLooksValid(t)
    fun clipboardToken(): String? = try {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val t = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim()
        if (looksLikeToken(t)) t else null
    } catch (e: Exception) { null }
    fun clearClipboard() = try {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("verde", ""))
    } catch (e: Exception) {}

    // v1.5 PRIMARY: token -> session. No RSA, no approve screen, no pending request.
    suspend fun tokenLogin(base: String, token: String): Pair<String, JSONObject> {
        val r = http("POST", "$base/api/login", timeout = 6000,
            json = JSONObject().put("token", token).put("device_id", store.deviceId).toString())
        ui = ui.copy(loginCode = r.code, endpointTried = base)
        if (r.code != 200) {
            val j = runCatching { JSONObject(r.body) }.getOrNull()
            throw Exception("login HTTP ${r.code} " + (j?.optString("code") ?: "") + " " + (j?.optString("error") ?: r.body.take(120)))
        }
        val ck = r.cookie ?: throw Exception("login HTTP 200 but no session cookie issued")
        return ck to JSONObject(r.body)
    }

    suspend fun handshake(base: String, token: String?): Pair<String, JSONObject> {
        val ch = http("GET", "$base/handshake/challenge?device_id=${store.deviceId}", timeout = 4000)
        if (ch.code != 200) throw Exception("challenge HTTP ${ch.code}: ${ch.body.take(100)}")
        val cj = JSONObject(ch.body); val nonce = cj.getString("nonce"); val serverId = cj.getString("server_id")
        val pub = store.rsaPublic()
        val mod = canonB64(pub.modulus); val exp = canonB64(pub.publicExponent)
        val body = JSONObject().put("device_id", store.deviceId).put("name", "Galaxy A42 Verde Portal")
            .put("pubkey_mod", mod).put("pubkey_exp", exp).put("nonce", nonce)
            .put("signature", store.sign("$nonce.${store.deviceId}.$serverId"))
        if (token != null) body.put("proof", hmacHex(token, "$nonce.${store.deviceId}.$mod"))
        val r = http("POST", "$base/handshake", json = body.toString(), timeout = 5000)
        if (r.code != 200) {
            val j = runCatching { JSONObject(r.body) }.getOrNull()
            throw HandshakeDenied(j?.optString("code", "http_${r.code}") ?: "http_${r.code}",
                "handshake HTTP ${r.code} " + (j?.optString("error") ?: r.body.take(120)))
        }
        val ck = r.cookie ?: throw Exception("no session issued")
        return ck to JSONObject(r.body)
    }

    suspend fun finishLive(base: String, ck: String, hs: JSONObject, tokenOverride: String? = null): Boolean {
        val fp = hs.optString("fingerprint"); val known = store.fingerprint
        if (known != null && known != fp) {
            ui = ui.copy(phase = "WARNING", base = base, fingerprint = fp, mismatch = true,
                detail = "Server fingerprint changed. Known $known, now $fp. Re-pair only if you rebuilt verde.")
            return false
        }
        if (tokenOverride != null) store.saveToken(tokenOverride)
        store.fingerprint = fp; store.paired = true; cookie = ck
        ui = ui.copy(phase = "LIVE", base = base, fingerprint = fp, paired = true,
            detail = "LIVE token session · ${Endpoints.label(base)} · server v${hs.optString("version", "?")} · app v$appVersion")
        return true
    }

    // v1.3 approval overhaul: LAN first, explicit timeouts, backoff poll, visible countdown,
    // handshake retry. Approval can come from verde APPROVE tap OR Samsung ADB master script.
    suspend fun pairWithApproveInner() {
        ui = ui.copy(phase = "PAIRING", detail = "Requesting pairing — HOME LAN first, then TAILNET…", mismatch = false)
        var lastErr = "verde unreachable"
        for (base in Endpoints.ALL) {
            try {
                ui = ui.copy(phase = "PAIRING", base = base, detail = "Trying ${Endpoints.label(base)} ($base)…")
                val health = http("GET", "$base/health", timeout = 3000)
                if (health.code != 200) { lastErr = "${Endpoints.label(base)} health HTTP ${health.code}"; continue }
                ui = ui.copy(phase = "PAIRING", base = base, detail = "Verde found on ${Endpoints.label(base)} — sending pair request…")
                val pub = store.rsaPublic()
                val mod = canonB64(pub.modulus); val exp = canonB64(pub.publicExponent)
                val req = http("POST", "$base/pair/request", timeout = 5000, json = JSONObject()
                    .put("device_id", store.deviceId).put("name", "Galaxy A42 Verde Portal")
                    .put("pubkey_mod", mod).put("pubkey_exp", exp).toString())
                if (req.code != 200) throw Exception("HTTP ${req.code}: " + runCatching { JSONObject(req.body).optString("error") }.getOrDefault(req.body.take(120)))
                val rid = JSONObject(req.body).optString("request_id")
                val ttl = JSONObject(req.body).optInt("expires_in", 300)
                val deadline = System.currentTimeMillis() + (ttl + 15) * 1000L
                var pollMs = 1000L; var noneCount = 0; var netFails = 0
                while (System.currentTimeMillis() < deadline) {
                    val left = ((deadline - System.currentTimeMillis()) / 1000).coerceAtLeast(0)
                    ui = ui.copy(phase = "WAITING APPROVAL", base = base,
                        detail = "Request LIVE via ${Endpoints.label(base)} — waiting AUTO-APPROVE by verde-complete.sh on this Samsung (no verde screen needed). ${left}s left.")
                    delay(pollMs); pollMs = minOf(pollMs * 3 / 2 + 250, 4000L)
                    val st = try { http("GET", "$base/pair/status?device_id=${store.deviceId}&request_id=$rid", timeout = 4000) }
                        catch (e: Exception) {
                            netFails++
                            if (netFails >= 8) throw Exception("lost verde during approval (${e.message})")
                            ui = ui.copy(detail = "Waiting approval… verde unreachable, retry $netFails/8 (${left}s left)")
                            continue
                        }
                    netFails = 0
                    if (st.code != 200) { ui = ui.copy(detail = "Waiting approval… status HTTP ${st.code} via ${Endpoints.label(base)} (retrying, ${left}s left)"); continue }
                    when (JSONObject(st.body).optString("status")) {
                        "approved" -> {
                            ui = ui.copy(phase = "APPROVED", detail = "Approved — auto handshake/login…")
                            var hsErr = ""
                            for (attempt in 1..3) {
                                try {
                                    val (ck, hs) = handshake(base, null)
                                    if (finishLive(base, ck, hs)) return else return
                                } catch (e: Exception) { hsErr = errText(e); delay(1500L * attempt) }
                            }
                            ui = ui.copy(phase = "PAIRING FAILED", detail = "Approved on verde but handshake failed 3x: $hsErr. Tap Pair to retry.")
                            return
                        }
                        "denied" -> { ui = ui.copy(phase = "PAIRING DENIED", detail = "Denied on verde. Tap Pair to try again."); return }
                        "expired" -> { ui = ui.copy(phase = "PAIRING EXPIRED", detail = "Approval window expired. Tap Pair again."); return }
                        "none" -> {
                            noneCount++
                            if (noneCount >= 5) { ui = ui.copy(phase = "PAIRING FAILED", detail = "Verde lost the request (server restarted?). Tap Pair again — pending now survives restart in v1.3."); return }
                            ui = ui.copy(detail = "Waiting approval… verde reports no request yet ($noneCount/5, ${left}s left)")
                        }
                        else -> noneCount = 0
                    }
                }
                ui = ui.copy(phase = "PAIRING EXPIRED", detail = "No approval in ${ttl / 60} minutes. Tap Pair again."); return
            } catch (e: Exception) { lastErr = "${Endpoints.label(base)}: ${errText(e)}" }
        }
        ui = ui.copy(phase = "PAIRING FAILED", detail = "Pair failed — $lastErr. Check verde node is up, then tap Pair to retry.")
    }

    suspend fun pairWithApprove() {
        if (pairing) return
        pairing = true
        try { pairWithApproveInner() } finally { pairing = false }
    }

    suspend fun connectInner(tokenOverride: String? = null, source: String = "auto") {
        // Token priority: deep link (master script) > saved encrypted > clipboard (master set it).
        var tokenState = "none"
        var token: String? = null
        if (looksLikeToken(tokenOverride)) { token = tokenOverride!!.trim(); tokenState = "deep-link" }
        else if (store.token() != null) { token = store.token(); tokenState = "saved-encrypted" }
        else clipboardToken()?.let { token = it; tokenState = "clipboard" }
        ui = ui.copy(phase = "CONNECTING", tokenState = tokenState, healthCode = 0, loginCode = 0, mismatch = false,
            detail = "Tap #$tapCount ($source): token=$tokenState · checking HOME LAN then TAILNET · device ${store.deviceId.take(8)}")
        if (token == null) {
            ui = ui.copy(phase = "NEED TOKEN", paired = false,
                detail = "No token saved, none in clipboard. Run verde-complete.sh on this Samsung (it injects the token by deep link + clipboard), or paste token below and tap CONNECT. Health check still runs on next tap.")
            // still prove reachability so the tap is never a silent no-op
            for (base in Endpoints.ALL) {
                try {
                    val h = http("GET", "$base/health", timeout = 3000)
                    ui = ui.copy(endpointTried = base, healthCode = h.code,
                        detail = "NEED TOKEN · ${Endpoints.label(base)} health HTTP ${h.code} ${h.body.take(80)} · run verde-complete.sh to inject token")
                    if (h.code == 200) break
                } catch (e: Exception) {
                    ui = ui.copy(endpointTried = base, healthCode = -1,
                        detail = "NEED TOKEN · ${Endpoints.label(base)} unreachable: ${errText(e)}")
                }
            }
            return
        }
        var lastErr = "verde unreachable"
        for (base in Endpoints.ALL) {
            try {
                ui = ui.copy(phase = "CONNECTING", base = base, endpointTried = base,
                    detail = "Tap #$tapCount: health ${Endpoints.label(base)} $base …")
                val health = http("GET", "$base/health", timeout = 3500)
                ui = ui.copy(healthCode = health.code, endpointTried = base,
                    detail = "Health ${Endpoints.label(base)} HTTP ${health.code} ${health.body.take(80)} — token login…")
                if (health.code != 200) { lastErr = "${Endpoints.label(base)} health HTTP ${health.code}"; continue }
                val (ck, hs) = tokenLogin(base, token!!)
                store.saveToken(token!!)
                if (tokenState == "clipboard" || tokenState == "deep-link") clearClipboard()
                ui = ui.copy(tokenState = "saved-encrypted", loginCode = 200)
                finishLive(base, ck, hs, null)
                return
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                lastErr = "${Endpoints.label(base)}: ${errText(e)}"
                ui = ui.copy(detail = "Tap #$tapCount failed on ${Endpoints.label(base)}: $lastErr — trying next endpoint…")
                if (lastErr.contains("wrong_token") || lastErr.contains("lockdown") || lastErr.contains("unknown_device")) break
            }
        }
        ui = ui.copy(phase = "CONNECT FAILED", paired = false,
            detail = "CONNECT FAILED — $lastErr · health=${ui.healthCode} login=${ui.loginCode} token=$tokenState. Run verde-complete.sh (re-injects current token) or paste current token below.")
    }

    var connecting by remember { mutableStateOf(false) }
    suspend fun connect(tokenOverride: String? = null, source: String = "auto") {
        if (connecting) { ui = ui.copy(detail = "Already connecting (${elapsedSec}s) — tap CONNECT again to restart it.") ; return }
        connecting = true; elapsedSec = 0
        try { connectInner(tokenOverride, source) } finally { connecting = false }
    }
    fun startConnect(tokenOverride: String? = null, source: String = "button") {
        tapCount++
        val running = connectJob?.isActive == true
        ui = ui.copy(phase = "CONNECTING",
            detail = "Tap #$tapCount received ($source)${if (running) " — restarting stuck connect" else ""}…")
        if (running) { connectJob?.cancel(); connecting = false }
        connectJob = scope.launch {
            try { connect(tokenOverride, source) }
            catch (e: CancellationException) { throw e }
            catch (e: Throwable) { connecting = false; ui = ui.copy(phase = "CONNECT FAILED", detail = "Connect error contained: ${errText(e)} — tap CONNECT to retry.") }
        }
    }

    LaunchedEffect(tick) { if (tick > 0) startConnect(source = "reconnect") else connect(source = "launch") }
    LaunchedEffect(connecting) {
        if (connecting) { while (connecting) { delay(1000); elapsedSec++ } }
    }
    LaunchedEffect(pairToken.value) {
        pairToken.value?.let { t -> startConnect(t.ifEmpty { null }, "deep-link"); pairToken.value = null }
    }
    LaunchedEffect(ui.base, cookie) {
        val base = ui.base; val ck = cookie ?: return@LaunchedEffect
        if (base.isEmpty()) return@LaunchedEffect
        while (isActive) {
            try {
                val st = async(Dispatchers.IO) { http("GET", "$base/status", ck) }
                val wf = async(Dispatchers.IO) { http("GET", "$base/wifi", ck) }
                val ev = async(Dispatchers.IO) { http("GET", "$base/events", ck) }
                val se = async(Dispatchers.IO) { http("GET", "$base/security/events", ck) }
                val al = async(Dispatchers.IO) { http("GET", "$base/security/allowlist", ck) }
                val s = st.await(); val w = wf.await(); val e = ev.await(); val sec = se.await(); val allow = al.await()
                if (s.code == 401) { cookie = null; ui = ui.copy(phase = "CONNECTING", detail = "Session expired (401) — token re-login…"); connect(source = "session-expired"); break }
                ui = ui.copy(
                    status = if (s.code == 200) JSONObject(s.body) else ui.status,
                    wifi = if (w.code == 200) JSONObject(w.body) else ui.wifi,
                    events = if (e.code == 200) JSONObject(e.body).optJSONArray("events")?.let { a -> List(a.length()) { a.optString(it) } } ?: ui.events else ui.events,
                    secEvents = if (sec.code == 200) JSONObject(sec.body).optJSONArray("events")?.let { a -> List(a.length()) { a.optJSONObject(it) ?: JSONObject() } } ?: ui.secEvents else ui.secEvents,
                    secUnacked = if (sec.code == 200) JSONObject(sec.body).optInt("unacked", 0) else ui.secUnacked,
                    lockdown = if (sec.code == 200) JSONObject(sec.body).optBoolean("lockdown", false) else ui.lockdown,
                    allowlist = if (allow.code == 200) JSONObject(allow.body).optJSONObject("allowlist")?.toString() ?: ui.allowlist else ui.allowlist)
            } catch (e: CancellationException) { throw e } catch (e: Throwable) { ui = ui.copy(detail = "Poll: ${errText(e)}") }
            delay(4000)
        }
    }

    LaunchedEffect(ui.base, cookie) {
        val base = ui.base; val ck = cookie ?: return@LaunchedEffect; if (base.isEmpty()) return@LaunchedEffect
        while (isActive) {
            try { val r = http("GET", "$base/compute", ck); if (r.code == 200) ui = ui.copy(compute = JSONObject(r.body).optJSONObject("compute")) }
            catch (e: CancellationException) { throw e } catch (e: Throwable) { /* status poll reports errors */ }
            delay(1000)
        }
    }
    LaunchedEffect(ui.base, cookie, ui.camMode, safeMode) {
        val base = ui.base; val ck = cookie ?: return@LaunchedEffect; if (base.isEmpty()) return@LaunchedEffect
        if (safeMode) {
            // SAFE MODE: snapshot only, no MJPEG stream (stream crash loop breaker).
            ui = ui.copy(detail = "SAFE MODE: snapshot-only camera (stream disabled after crashes). Tap Retry stream to re-enable.")
            while (isActive) {
                try {
                    val b = httpBitmap("$base/camera/snapshot?t=${System.currentTimeMillis()}", ck)
                    if (b != null) ui = ui.copy(bitmap = b, camRoute = Endpoints.label(base) + " SAFE snapshot")
                } catch (e: CancellationException) { throw e } catch (e: Throwable) { /* next snapshot */ }
                delay(1500)
            }
        }
        var fails = 0
        while (isActive) {
            try {
                mjpegStream(base, ck) { bmp, fps, lat ->
                    ui = ui.copy(bitmap = bmp, camFps = fps, camLatencyMs = lat, camRoute = Endpoints.label(base))
                }
                fails = 0
            } catch (e: CancellationException) { throw e }
              catch (e: Throwable) {
                fails++
                ui = ui.copy(detail = "Camera stream reconnect #$fails: ${errText(e)}")
                if (fails >= 2) {
                    // Stream keeps dying: persist safe mode, snapshot-only from now on.
                    try { store.safeMode = true } catch (x: Throwable) {}
                    safeMode = true
                    break
                }
                delay(minOf(750L * fails, 5000L))
              }
        }
    }
    MaterialTheme(colorScheme = darkColorScheme(background = Bg, surface = Panel, primary = Mint, onBackground = Color.White, onSurface = Color.White)) {
        Column(Modifier.fillMaxSize().background(Bg).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column { Text("VERDE PORTAL", fontSize = 26.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Text("HOME NODE · VERDECAM · SIGNALS", color = Dim, fontSize = 11.sp, letterSpacing = 2.sp) }
                Pill(ui.phase, if (ui.phase == "LIVE") Mint else if (ui.phase == "WARNING") Red else Amber)
            }
            Text(ui.detail, color = Dim, fontSize = 13.sp)
            if (ui.fingerprint.isNotEmpty()) Text("Server fingerprint  ${ui.fingerprint}   Device  ${store.deviceId.take(8)}", color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)

            Box(Modifier.fillMaxWidth().aspectRatio(4f / 3f).clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)), contentAlignment = Alignment.Center) {
                val bmp = ui.bitmap
                if (bmp != null) Image(bmp.asImageBitmap(), "Verde camera", Modifier.fillMaxSize(), contentScale = ContentScale.Crop)
                else Text(if (ui.phase == "LIVE") "VERDECAM STARTING…" else "CAMERA WAITING FOR LOGIN", color = Dim, letterSpacing = 2.sp)
                val boxes = ui.compute?.optJSONArray("boxes")
                if (bmp != null && boxes != null && boxes.length() > 0) Canvas(Modifier.fillMaxSize()) {
                    for (i in 0 until boxes.length()) { val b = boxes.optJSONObject(i) ?: continue
                        drawRect(color = Mint, topLeft = Offset((b.optDouble("x",0.0)*size.width).toFloat(), (b.optDouble("y",0.0)*size.height).toFloat()),
                            size = Size((b.optDouble("w",0.0)*size.width).toFloat(), (b.optDouble("h",0.0)*size.height).toFloat()), style = Stroke(width = 3f)) }
                }
                Text(if (ui.bitmap != null && ui.phase == "LIVE") "● VERDECAM LIVE" else "● VERDECAM", color = Mint, fontSize = 11.sp, modifier = Modifier.align(Alignment.TopStart).padding(12.dp))
                Text("${"%.1f".format(ui.camFps)} fps · ${if(ui.camLatencyMs>=0) ui.camLatencyMs.toString()+"ms" else "—"} · ${ui.camMode.uppercase()} · ${ui.camRoute}", color = Mint, fontSize = 11.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.align(Alignment.BottomStart).padding(12.dp))
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("boost" to "⚡ BOOST", "balanced" to "BALANCED", "quality" to "QUALITY").forEach { (m,label) ->
                    FilterChip(selected = ui.camMode == m, onClick = {
                        ui = ui.copy(camMode = m, detail = "Camera ${m.uppercase()} — applying…")
                        scope.launch { try { val ck=cookie; val base=ui.base; if(ck!=null && base.isNotEmpty()){ val r=http("POST","$base/camera/mode?mode=$m",ck); ui=ui.copy(detail="Camera ${m.uppercase()} HTTP ${r.code} — stream reconnecting") } } catch(e:CancellationException){ throw e } catch(e:Throwable){ ui=ui.copy(detail="Camera mode failed: ${errText(e)}") } }
                    }, label = { Text(label) }, modifier = Modifier.weight(1f))
                }
            }
            Text("BOOST = 640p Q55 15fps lowest latency · QUALITY = 720p Q85 5fps · thermal/battery auto-throttle, no hardware overclock", color = Dim, fontSize = 11.sp)
            val comp = ui.compute; val compMode = comp?.optString("mode", "server") ?: "server"
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("server" to "SERVER COMPUTE", "boost" to "⚡ COMPUTE BOOST", "raw" to "RAW STREAM").forEach { (m,label) ->
                    FilterChip(selected = compMode == m, onClick = {
                        scope.launch { try { val ck=cookie; val base=ui.base; if(ck!=null && base.isNotEmpty()){ val r=http("POST","$base/compute/mode?mode=$m",ck); if(r.code==200) ui=ui.copy(compute=JSONObject(r.body).optJSONObject("compute"), detail="Server compute ${m.uppercase()}") else ui=ui.copy(detail="Compute mode HTTP ${r.code}") } } catch(e:CancellationException){ throw e } catch(e:Throwable){ ui=ui.copy(detail="Compute mode failed: ${errText(e)}") } }
                    }, label = { Text(label, fontSize = 11.sp) }, modifier = Modifier.weight(1f))
                }
            }
            Text(if (comp == null) "SERVER COMPUTE — waiting for verde node…" else
                "SERVER COMPUTE ${compMode.uppercase()} · motion ${"%.2f".format(comp.optDouble("motion_score",0.0))}${if(comp.optBoolean("motion"))" ● MOTION" else ""} · boxes ${comp.optJSONArray("boxes")?.length() ?: 0} · bright ${comp.optDouble("brightness",0.0).toInt()} · sharp ${"%.1f".format(comp.optDouble("sharpness",0.0))} · scene ${"%.1f".format(comp.optDouble("scene_change",0.0))}\n" +
                "verde CPU ${if(comp.isNull("cpu_percent"))"—" else comp.optDouble("cpu_percent").toInt().toString()+"%"} · load ${"%.2f".format(comp.optDouble("load1",0.0))} · temp ${if(comp.isNull("temp_c"))"—" else "%.0f°C".format(comp.optDouble("temp_c"))} · compute ${"%.0f".format(comp.optDouble("compute_ms",0.0))}ms @ ${"%.1f".format(comp.optDouble("effective_fps",0.0))}fps${if(comp.optBoolean("throttled"))" throttled" else ""} · cam rec ${comp.optString("recommended_camera_mode","balanced").uppercase()}",
                color = if (comp?.optBoolean("motion") == true) Amber else Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
            val compEvents = comp?.optJSONArray("events")
            if (compEvents != null && compEvents.length() > 0) {
                val lastEv = compEvents.optJSONObject(compEvents.length()-1)
                Text("Motion timeline: ${compEvents.length()} event(s) · last score ${"%.2f".format(lastEv?.optDouble("score",0.0) ?: 0.0)} · snapshot ${lastEv?.optString("snapshot_url","") ?: ""}", color = Dim, fontSize = 11.sp)
            }

            val st = ui.status; val bat = st?.optJSONObject("battery")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("VPN / TAILNET", if (ui.base.contains("100.86")) "CONNECTED" else "STANDBY", "100.86.112.88:8788", Modifier.weight(1f))
                CardBox("NETWORK", if (ui.base.isEmpty()) "—" else Endpoints.label(ui.base), ui.base.removePrefix("http://"), Modifier.weight(1f))
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("BATTERY", bat?.optInt("percentage", -1)?.let { if (it >= 0) "$it%" else "—" } ?: "—", bat?.optString("status", "") ?: "", Modifier.weight(1f))
                CardBox("WI-FI SIGNALS", ui.wifi?.optInt("count", 0)?.toString() ?: "—", "BSSIDs seen ${st?.optInt("bssids_seen_total", 0) ?: 0}", Modifier.weight(1f))
            }
            val pw = st?.optJSONObject("power"); val lanTv = st?.optJSONObject("lan")?.optJSONObject("tv")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("TV POWER / CHARGING", if (pw?.optBoolean("charging") == true) "CHARGING " + pw.optString("source").uppercase() else if (pw == null) "—" else "NOT CHARGING",
                    (pw?.optString("inference") ?: "verde on TV USB"), Modifier.weight(1f))
                CardBox("TV / LAN", if (lanTv?.optBoolean("online") == true) "TV ONLINE" else if (lanTv == null) "—" else "TV OFFLINE",
                    "BeyondTV5 " + (lanTv?.optString("ip") ?: "192.168.4.23") + if (lanTv?.optBoolean("adb_open") == true) " · ADB OPEN" else " · TV Agent", Modifier.weight(1f))
            }
            val part = st?.optJSONObject("partition"); val partStd = part?.optJSONObject("standard_side")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("SERVER PARTITION", if (part?.optBoolean("enabled") == true) "LOGICAL ✓" else if (part == null) "—" else "NOT APPLIED",
                    "sandbox · " + (part?.optDouble("used_mb", 0.0)?.toString() ?: "—") + "/" + (part?.optInt("quota_mb", 512)?.toString() ?: "512") + "MB · node 8788 · cam localhost", Modifier.weight(1f))
                CardBox("STANDARD PHONE", if (partStd?.optBoolean("sync_off") == true) "QUIET" else "—",
                    (partStd?.optInt("disabled_count", 0)?.toString() ?: "0") + " apps off · sync " + if (partStd?.optBoolean("sync_off") == true) "off" else "on" + " · DND " + if (partStd?.optBoolean("dnd") == true) "on" else "off", Modifier.weight(1f))
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("MOTION", st?.optInt("motion_events", 0)?.toString() ?: "—", "events", Modifier.weight(1f))
                CardBox("UPTIME", st?.optLong("uptime_s", 0)?.let { "${it / 3600}h ${(it % 3600) / 60}m" } ?: "—", "node", Modifier.weight(1f))
            }

            // v1.5 CONNECT card: ALWAYS visible, button ALWAYS enabled. Every tap shows status.
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, if (ui.phase == "LIVE") Mint else Amber, RoundedCornerShape(16.dp)).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("CONNECT — TOKEN LOGIN", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                Text("Primary login is the node token (injected by verde-complete.sh via deep link/clipboard, then saved encrypted). RSA approve pairing is fallback only.", color = Dim, fontSize = 13.sp)
                Button(onClick = { startConnect(source = "CONNECT button") }, modifier = Modifier.fillMaxWidth().height(64.dp)) {
                    Text(when {
                        connecting -> "CONNECTING… ${elapsedSec}s · tap to restart"
                        ui.phase == "LIVE" -> "↻ RECONNECT — TOKEN LOGIN"
                        ui.phase == "CONNECT FAILED" || ui.phase == "NEED TOKEN" -> "↻ RETRY CONNECT"
                        else -> "▶ CONNECT"
                    }, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                }
                Text(ui.phase + " — " + ui.detail, color = if (ui.phase.contains("FAILED") || ui.phase == "NEED TOKEN") Red else if (ui.phase == "LIVE") Mint else Amber, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                OutlinedTextField(paste, { paste = it }, label = { Text("Node token (paste if needed)") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(onClick = { startConnect(paste.trim(), "pasted token") }, enabled = paste.isNotBlank()) { Text("Connect with token") }
                    OutlinedButton(onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        paste = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString() ?: ""
                        ui = ui.copy(detail = if (looksLikeToken(paste)) "Clipboard token found (${paste.length} chars) — tap Connect with token." else "Clipboard does not contain a token. Run verde-complete.sh.")
                    }) { Text("Paste clipboard") }
                }
                OutlinedButton(onClick = { scope.launch { try { pairWithApprove() } catch(e:CancellationException){ throw e } catch(e:Throwable){ pairing=false; ui=ui.copy(phase="PAIRING FAILED", detail="Pairing error contained: ${errText(e)}") } } }, enabled = !pairing, modifier = Modifier.fillMaxWidth()) {
                    Text(if (pairing) "APPROVE PAIRING RUNNING…" else "Fallback: RSA pair via APPROVE")
                }
            }
            // DIAGNOSTICS — exact codes, no guessing
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("DIAGNOSTICS", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                Text("app v$appVersion · phase ${ui.phase} · taps $tapCount · connecting ${elapsedSec}s", color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                Text("endpoint ${ui.endpointTried.ifEmpty { ui.base.ifEmpty { "none yet" } }}", color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                Text("health HTTP ${ui.healthCode} · login HTTP ${ui.loginCode} · token ${ui.tokenState}", color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                Text("device ${store.deviceId} · server fp ${ui.fingerprint.ifEmpty { "unknown" }}", color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                Text("camera ${if (safeMode) "SAFE MODE snapshot-only" else "MJPEG stream"} · crashes ${try { store.crashCount } catch (e: Throwable) { -1 }}", color = if (safeMode) Amber else Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                if (safeMode) OutlinedButton(onClick = {
                    try { store.safeMode = false } catch (e: Throwable) {}
                    safeMode = false
                    ui = ui.copy(detail = "Safe mode off — MJPEG stream retrying.")
                }, modifier = Modifier.fillMaxWidth()) { Text("Retry MJPEG stream (exit safe mode)") }
            }

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = { tick++ }, modifier = Modifier.weight(1f)) { Text("Reconnect") }
                OutlinedButton(onClick = {
                    try { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://login.tailscale.com")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (e: Exception) {}
                    try { ctx.startActivity(ctx.packageManager.getLaunchIntentForPackage("com.tailscale.ipn")?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (e: Exception) {}
                }, modifier = Modifier.weight(1f)) { Text("Tailscale") }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(onClick = {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("verde", "http://100.86.112.88:8788/login"))
                }, modifier = Modifier.weight(1f)) { Text("Copy portal URL") }
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        val ck = cookie; val base = ui.base
                        if (ck != null && base.isNotEmpty()) try { http("POST", "$base/handshake/revoke", ck, JSONObject().put("device_id", store.deviceId).toString()) } catch (e: Exception) {}
                        withContext(Dispatchers.Main) { cookie = null; store.clearPairing(); ui = Ui(phase = "NEED TOKEN", detail = "Login cleared on this phone. Run verde-complete.sh or paste token to reconnect.") }
                    }
                }, modifier = Modifier.weight(1f)) { Text("Clear login") }
            }

            // INTRUSION CENTER - Samsung only
            if (ui.secUnacked > 0) {
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color(0xFF2A0B0B)).border(2.dp, Red, RoundedCornerShape(16.dp)).padding(16.dp)) {
                    Text("⚠ INTRUSION ALERTS: ${ui.secUnacked} UNACKNOWLEDGED", color = Red, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                    Text("Unknown device / ADB / portal attempt on TV, verde or portal. Only this Samsung is allowed.", color = Color.White, fontSize = 13.sp)
                }
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, if (ui.secUnacked > 0) Red else Line, RoundedCornerShape(16.dp)).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("INTRUSION CENTER", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Pill(if (ui.lockdown) "LOCKDOWN" else if (ui.secUnacked > 0) "${ui.secUnacked} ALERTS" else "SAMSUNG ONLY", if (ui.lockdown || ui.secUnacked > 0) Red else Mint)
                }
                Text("Allowlist: this Samsung (paired RSA key = strong identity; IP/MAC are spoofable hints). Guard service polls verde every 15s and notifies immediately. TV/verde ADB probes, failed logins/handshakes and unknown IPs alert here + notification.", color = Dim, fontSize = 12.sp)
                if (ui.allowlist.isNotEmpty()) Text(ui.allowlist, color = Dim, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                if (ui.secEvents.isEmpty()) Text("No intrusion events. Guard watching.", color = Mint, fontSize = 13.sp)
                else ui.secEvents.takeLast(12).reversed().forEach { e ->
                    val sev = e.optString("severity")
                    Text("${sev.uppercase()}  ${e.optString("kind")}  ${e.optString("ip")}${if (e.optBoolean("acked")) "  ✓" else ""}",
                        color = if (sev == "critical" || sev == "high") Red else Amber, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                    Text(e.optString("detail"), color = Dim, fontSize = 11.sp)
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(onClick = {
                        scope.launch(Dispatchers.IO) {
                            val ck = cookie; val base = ui.base
                            if (ck != null && base.isNotEmpty()) try { http("POST", "$base/security/ack", ck, JSONObject().put("id", "all").toString()) } catch (e: Exception) {}
                            withContext(Dispatchers.Main) { tick++ }
                        }
                    }, modifier = Modifier.weight(1f)) { Text("Acknowledge all") }
                    Button(onClick = {
                        if (!confirmLock && !ui.lockdown) { confirmLock = true }
                        else scope.launch(Dispatchers.IO) {
                            val ck = cookie; val base = ui.base
                            if (ck != null && base.isNotEmpty()) try { http("POST", "$base/security/lockdown", ck, JSONObject().put("on", !ui.lockdown).toString()) } catch (e: Exception) {}
                            withContext(Dispatchers.Main) { confirmLock = false; tick++ }
                        }
                    }, modifier = Modifier.weight(1f), colors = ButtonDefaults.buttonColors(containerColor = if (ui.lockdown) Mint else Red)) {
                        Text(if (ui.lockdown) "Lift lockdown" else if (confirmLock) "CONFIRM LOCKDOWN" else "LOCKDOWN")
                    }
                }
                if (confirmLock) Text("Lockdown revokes all sessions, disables token login (paired Samsung only). Then rotate token + run scripts/lockdown.sh to disable verde/TV ADB.", color = Amber, fontSize = 12.sp)
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp)) {
                Text("WI-FI", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                val nets = ui.wifi?.optJSONArray("networks")
                if (nets == null || nets.length() == 0) Text("No scan yet", color = Dim)
                else for (i in 0 until minOf(nets.length(), 8)) {
                    val n = nets.optJSONObject(i) ?: continue
                    Text("${n.optString("ssid", "(hidden)")}   ${n.optInt("rssi", 0)} dBm   ch ${n.optInt("channel", 0)}", color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp)) {
                Text("EVENTS / LOGIN AUDIT", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                if (ui.events.isEmpty()) Text("No events yet", color = Dim)
                else ui.events.takeLast(10).reversed().forEach { Text(it, color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable fun Pill(text: String, color: Color) {
    Box(Modifier.clip(RoundedCornerShape(50)).border(1.dp, color, RoundedCornerShape(50)).padding(horizontal = 12.dp, vertical = 6.dp)) {
        Text(text, color = color, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
    }
}
@Composable fun CardBox(title: String, value: String, sub: String, modifier: Modifier = Modifier) {
    Column(modifier.clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(14.dp)) {
        Text(title, color = Dim, fontSize = 10.sp, letterSpacing = 2.sp)
        Text(value, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Color.White)
        Text(sub, color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
    }
}
