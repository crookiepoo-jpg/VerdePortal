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
import androidx.compose.ui.graphics.asImageBitmap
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
fun errText(e: Exception): String = (e.javaClass.simpleName + ": " + (e.message ?: "no detail")).take(180)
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
            .putString("tok_ct", java.util.Base64.getEncoder().encodeToString(ct)).apply()
    }
    fun token(): String? = try {
        val iv = java.util.Base64.getDecoder().decode(p.getString("tok_iv", null) ?: return null)
        val ct = java.util.Base64.getDecoder().decode(p.getString("tok_ct", null) ?: return null)
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(128, iv))
        String(c.doFinal(ct))
    } catch (e: Exception) { null }
    fun clearPairing() { p.edit().remove("tok_iv").remove("tok_ct").remove("fingerprint").putBoolean("paired", false).commit() }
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
suspend fun http(method: String, url: String, cookie: String? = null, json: String? = null, timeout: Int = 6000): Net = withContext(Dispatchers.IO) {
    val c = URL(url).openConnection() as HttpURLConnection
    c.requestMethod = method; c.connectTimeout = timeout; c.readTimeout = timeout
    c.setRequestProperty("Accept", "application/json")
    if (cookie != null) c.setRequestProperty("Cookie", cookie)
    if (json != null) { c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(json.toByteArray()) } }
    val code = c.responseCode
    val stream = if (code in 200..399) c.inputStream else c.errorStream
    val body = stream?.bufferedReader()?.readText() ?: ""
    val setCookie = c.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(";")
    c.disconnect(); Net(code, body, setCookie)
}
suspend fun httpBitmap(url: String, cookie: String): Bitmap? = withContext(Dispatchers.IO) {
    val c = URL(url).openConnection() as HttpURLConnection
    c.connectTimeout = 6000; c.readTimeout = 9000; c.setRequestProperty("Cookie", cookie)
    if (c.responseCode != 200) { c.disconnect(); return@withContext null }
    val bmp = BitmapFactory.decodeStream(c.inputStream); c.disconnect(); bmp
}

data class Ui(
    val phase: String = "STARTING", val base: String = "", val detail: String = "Discovering verde…",
    val fingerprint: String = "", val mismatch: Boolean = false,
    val status: JSONObject? = null, val wifi: JSONObject? = null, val events: List<String> = emptyList(),
    val bitmap: Bitmap? = null, val paired: Boolean = false,
    val secEvents: List<JSONObject> = emptyList(), val secUnacked: Int = 0, val lockdown: Boolean = false, val allowlist: String = ""
)

class MainActivity : ComponentActivity() {
    private var pairToken = mutableStateOf<String?>(null)
    private var camForce = mutableStateOf(false)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pairToken.value = intent?.data?.getQueryParameter("token") ?: if (intent?.data?.host == "connect") "" else null
        camForce.value = intent?.getBooleanExtra("cam_mode", false) == true
        val camera = CamDetect.isCameraDevice(this, camForce.value)
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= 33) perms += android.Manifest.permission.POST_NOTIFICATIONS
        if (camera) perms += android.Manifest.permission.CAMERA
        if (perms.isNotEmpty()) requestPermissions(perms.toTypedArray(), 7)
        if (!camera) AlertService.start(this)  // guard runs on Samsung viewer, not on verde camera
        setContent { if (CamDetect.isCameraDevice(this@MainActivity, camForce.value)) CameraScreen() else Portal(pairToken) }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent); setIntent(intent)
        pairToken.value = intent.data?.getQueryParameter("token") ?: if (intent.data?.host == "connect") "" else null
        if (intent.getBooleanExtra("cam_mode", false)) camForce.value = true
    }
}

val Bg = Color(0xFF050807); val Panel = Color(0xFF0B120E); val Mint = Color(0xFF3DFFB0)
val Dim = Color(0xFF8FA89A); val Amber = Color(0xFFFFB84D); val Red = Color(0xFFFF5A5A); val Line = Color(0xFF1D3328)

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
    val scope = rememberCoroutineScope()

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
            detail = "Mutual handshake verified · ${Endpoints.label(base)} · server v${hs.optString("version", "?")}")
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

    suspend fun connectInner(tokenOverride: String? = null) {
        ui = ui.copy(phase = "CONNECTING", detail = "Auto-login: HOME LAN first, tailnet fallback… device ${store.deviceId.take(8)}", mismatch = false)
        val token = tokenOverride ?: store.token()
        var lastErr = "verde unreachable"; var denied: String? = null
        for (base in Endpoints.ALL) {
            try {
                val health = http("GET", "$base/health", timeout = 3500)
                if (health.code != 200) { lastErr = "${Endpoints.label(base)} health HTTP ${health.code}"; continue }
                val (ck, hs) = handshake(base, token)
                if (finishLive(base, ck, hs, tokenOverride)) return
                denied = "fingerprint_mismatch"; lastErr = ui.detail; break  // re-pair below, never dead-end
            } catch (e: HandshakeDenied) {
                denied = e.code; lastErr = "${Endpoints.label(base)}: ${errText(e)}"
                if (e.code == "challenge_expired") continue
                break  // unknown/key-mismatch/revoked: re-pairing fixes it, other endpoint would deny too
            } catch (e: Exception) { lastErr = "${Endpoints.label(base)}: ${errText(e)}" }
        }
        if (tokenOverride != null) { ui = ui.copy(phase = "PAIRING FAILED", detail = "Token pairing failed — $lastErr"); return }
        // SELF-HEAL: any denial (stale registry, key mismatch, revoked, fingerprint change,
        // never paired) clears the stale paired flag and auto-requests pairing.
        // verde-complete.sh auto-approves via ADB; no verde browser screen involved.
        if (denied == "revoked") store.resetIdentity() else if (denied != null) store.clearPairing()
        ui = ui.copy(paired = false, phase = "RE-PAIRING",
            detail = "Auto-login denied (${denied ?: "unreachable"}: $lastErr) — self-healing: requesting pairing, master script auto-approves.")
        pairWithApprove()
    }

    var connecting by remember { mutableStateOf(false) }
    suspend fun connect(tokenOverride: String? = null) {
        if (connecting) return  // tick + deep-link effects must not race two handshakes/pairings
        connecting = true
        try { connectInner(tokenOverride) } finally { connecting = false }
    }

    LaunchedEffect(tick) { connect() }
    LaunchedEffect(pairToken.value) {
        pairToken.value?.let { t -> connect(t.ifEmpty { null }); pairToken.value = null }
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
                val bm = async(Dispatchers.IO) { httpBitmap("$base/camera/snapshot?t=${System.currentTimeMillis()}", ck) }
                val s = st.await(); val w = wf.await(); val e = ev.await(); val b = bm.await(); val sec = se.await(); val allow = al.await()
                if (s.code == 401) { cookie = null; connect(); break }
                ui = ui.copy(
                    status = if (s.code == 200) JSONObject(s.body) else ui.status,
                    wifi = if (w.code == 200) JSONObject(w.body) else ui.wifi,
                    events = if (e.code == 200) JSONObject(e.body).optJSONArray("events")?.let { a -> List(a.length()) { a.optString(it) } } ?: ui.events else ui.events,
                    bitmap = b ?: ui.bitmap,
                    secEvents = if (sec.code == 200) JSONObject(sec.body).optJSONArray("events")?.let { a -> List(a.length()) { a.optJSONObject(it) ?: JSONObject() } } ?: ui.secEvents else ui.secEvents,
                    secUnacked = if (sec.code == 200) JSONObject(sec.body).optInt("unacked", 0) else ui.secUnacked,
                    lockdown = if (sec.code == 200) JSONObject(sec.body).optBoolean("lockdown", false) else ui.lockdown,
                    allowlist = if (allow.code == 200) JSONObject(allow.body).optJSONObject("allowlist")?.toString() ?: ui.allowlist else ui.allowlist)
            } catch (e: Exception) { ui = ui.copy(detail = "Poll: ${errText(e)}") }
            delay(2500)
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
                Text(if (ui.bitmap != null && ui.phase == "LIVE") "● VERDECAM LIVE" else "● VERDECAM", color = Mint, fontSize = 11.sp, modifier = Modifier.align(Alignment.TopStart).padding(12.dp))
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
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CardBox("MOTION", st?.optInt("motion_events", 0)?.toString() ?: "—", "events", Modifier.weight(1f))
                CardBox("UPTIME", st?.optLong("uptime_s", 0)?.let { "${it / 3600}h ${(it % 3600) / 60}m" } ?: "—", "node", Modifier.weight(1f))
            }

            if (!ui.paired || ui.phase == "PAIRING REQUIRED" || ui.mismatch) {
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("PAIR THIS PHONE — AUTO-APPROVE", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Text("Tap Pair, then verde-complete.sh on this Samsung auto-approves via ADB and this phone logs in by itself. No verde browser screen, no token typing. Only this Samsung can request or approve.", color = Dim, fontSize = 13.sp)
                    Button(onClick = { scope.launch { pairWithApprove() } }, enabled = !pairing, modifier = Modifier.fillMaxWidth().height(64.dp)) {
                        Text(when { ui.phase == "WAITING APPROVAL" -> "WAITING AUTO-APPROVE…"; pairing -> "PAIRING…"; ui.phase == "PAIRING FAILED" -> "↻ RETRY PAIR — AUTO-APPROVE"; else -> "▶ PAIR — AUTO-APPROVE" }, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    }
                    Text(ui.phase + " — " + ui.detail, color = if (ui.phase.contains("FAILED") || ui.phase.contains("DENIED")) Red else Amber, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text("Fallback only (QR/token):", color = Dim, fontSize = 12.sp)
                    OutlinedTextField(paste, { paste = it }, label = { Text("Node token (once)") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(onClick = { scope.launch { connect(paste.trim()) } }, enabled = paste.isNotBlank()) { Text("Pair + login") }
                        OutlinedButton(onClick = {
                            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            paste = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString() ?: ""
                        }) { Text("Paste clipboard") }
                    }
                }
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
                        withContext(Dispatchers.Main) { cookie = null; store.clearPairing(); ui = Ui(phase = "PAIRING REQUIRED", detail = "Pairing revoked on verde and this phone.") }
                    }
                }, modifier = Modifier.weight(1f)) { Text("Revoke pairing") }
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
