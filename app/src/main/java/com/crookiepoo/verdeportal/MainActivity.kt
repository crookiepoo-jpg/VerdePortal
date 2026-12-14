package com.crookiepoo.verdeportal

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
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
    val ALL = listOf("http://100.86.112.88:8788", "http://192.168.4.26:8788")
    fun label(base: String) = if (base.contains("100.86")) "TAILNET / VPN" else "HOME LAN"
}
fun hmacHex(key: String, msg: String): String {
    val mac = Mac.getInstance("HmacSHA256"); mac.init(SecretKeySpec(key.toByteArray(), "HmacSHA256"))
    return mac.doFinal(msg.toByteArray()).joinToString("") { "%02x".format(it) }
}

class Store(ctx: Context) {
    private val p = ctx.getSharedPreferences("verde", Context.MODE_PRIVATE)
    val deviceId: String get() = p.getString("device_id", null) ?: UUID.randomUUID().toString().also { p.edit().putString("device_id", it).apply() }
    var fingerprint: String? get() = p.getString("fingerprint", null); set(v) = p.edit().putString("fingerprint", v).apply()
    var paired: Boolean get() = p.getBoolean("paired", false); set(v) = p.edit().putBoolean("paired", v).apply()
    fun saveToken(token: String) {
        val key = aesKey(); val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key)
        val ct = c.doFinal(token.toByteArray())
        p.edit().putString("tok_iv", Base64.encodeToString(c.iv, Base64.NO_WRAP))
            .putString("tok_ct", Base64.encodeToString(ct, Base64.NO_WRAP)).apply()
    }
    fun token(): String? = try {
        val iv = Base64.decode(p.getString("tok_iv", null) ?: return null, Base64.NO_WRAP)
        val ct = Base64.decode(p.getString("tok_ct", null) ?: return null, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(128, iv))
        String(c.doFinal(ct))
    } catch (e: Exception) { null }
    fun clearPairing() { p.edit().remove("tok_iv").remove("tok_ct").remove("fingerprint").putBoolean("paired", false).apply() }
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
        return Base64.encodeToString(sig.sign(), Base64.NO_WRAP)
    }
}

data class Net(val code: Int, val body: String, val cookie: String?)
fun http(method: String, url: String, cookie: String? = null, json: String? = null, timeout: Int = 6000): Net {
    val c = URL(url).openConnection() as HttpURLConnection
    c.requestMethod = method; c.connectTimeout = timeout; c.readTimeout = timeout
    c.setRequestProperty("Accept", "application/json")
    if (cookie != null) c.setRequestProperty("Cookie", cookie)
    if (json != null) { c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(json.toByteArray()) } }
    val code = c.responseCode
    val stream = if (code in 200..399) c.inputStream else c.errorStream
    val body = stream?.bufferedReader()?.readText() ?: ""
    val setCookie = c.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(";")
    c.disconnect(); return Net(code, body, setCookie)
}
fun httpBitmap(url: String, cookie: String): Bitmap? {
    val c = URL(url).openConnection() as HttpURLConnection
    c.connectTimeout = 6000; c.readTimeout = 9000; c.setRequestProperty("Cookie", cookie)
    if (c.responseCode != 200) { c.disconnect(); return null }
    val bmp = BitmapFactory.decodeStream(c.inputStream); c.disconnect(); return bmp
}

data class Ui(
    val phase: String = "STARTING", val base: String = "", val detail: String = "Discovering verde…",
    val fingerprint: String = "", val mismatch: Boolean = false,
    val status: JSONObject? = null, val wifi: JSONObject? = null, val events: List<String> = emptyList(),
    val bitmap: Bitmap? = null, val paired: Boolean = false
)

class MainActivity : ComponentActivity() {
    private var pairToken = mutableStateOf<String?>(null)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pairToken.value = intent?.data?.getQueryParameter("token")
        setContent { Portal(pairToken) }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent); setIntent(intent)
        pairToken.value = intent.data?.getQueryParameter("token")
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
    val scope = rememberCoroutineScope()

    suspend fun handshake(base: String, token: String?): Pair<String, JSONObject> {
        val ch = http("GET", "$base/handshake/challenge?device_id=${store.deviceId}")
        if (ch.code != 200) throw Exception("challenge ${ch.code}")
        val cj = JSONObject(ch.body); val nonce = cj.getString("nonce"); val serverId = cj.getString("server_id")
        val pub = store.rsaPublic()
        val mod = Base64.encodeToString(pub.modulus.toByteArray(), Base64.NO_WRAP)
        val exp = Base64.encodeToString(pub.publicExponent.toByteArray(), Base64.NO_WRAP)
        val body = JSONObject().put("device_id", store.deviceId).put("name", "Galaxy A42 Verde Portal")
            .put("pubkey_mod", mod).put("pubkey_exp", exp).put("nonce", nonce)
            .put("signature", store.sign("$nonce.${store.deviceId}.$serverId"))
        if (token != null) body.put("proof", hmacHex(token, "$nonce.${store.deviceId}.$mod"))
        val r = http("POST", "$base/handshake", json = body.toString())
        if (r.code != 200) throw Exception(JSONObject(r.body).optString("error", "handshake ${r.code}"))
        val ck = r.cookie ?: throw Exception("no session issued")
        return ck to JSONObject(r.body)
    }

    suspend fun connect(tokenOverride: String? = null) {
        ui = ui.copy(phase = "CONNECTING", detail = "Tailnet first, LAN fallback…", mismatch = false)
        val token = tokenOverride ?: store.token()
        var lastErr = "verde unreachable"
        for (base in Endpoints.ALL) {
            try {
                val health = http("GET", "$base/health", timeout = 3500)
                if (health.code != 200) { lastErr = "${Endpoints.label(base)} health ${health.code}"; continue }
                val (ck, hs) = handshake(base, token)
                val fp = hs.optString("fingerprint")
                val known = store.fingerprint
                if (known != null && known != fp) {
                    ui = ui.copy(phase = "WARNING", base = base, fingerprint = fp, mismatch = true,
                        detail = "Server fingerprint changed. Known $known, now $fp. Re-pair only if you rebuilt verde.")
                    return
                }
                if (tokenOverride != null) store.saveToken(tokenOverride)
                store.fingerprint = fp; store.paired = true; cookie = ck
                ui = ui.copy(phase = "LIVE", base = base, fingerprint = fp, paired = true,
                    detail = "Mutual handshake verified · ${Endpoints.label(base)}")
                return
            } catch (e: Exception) { lastErr = "${Endpoints.label(base)}: ${e.message}" }
        }
        ui = ui.copy(phase = if (store.paired) "OFFLINE" else "PAIRING REQUIRED", detail = lastErr)
    }

    LaunchedEffect(tick) { connect() }
    LaunchedEffect(pairToken.value) {
        pairToken.value?.let { t -> connect(t); pairToken.value = null }
    }
    LaunchedEffect(ui.base, cookie) {
        val base = ui.base; val ck = cookie ?: return@LaunchedEffect
        if (base.isEmpty()) return@LaunchedEffect
        while (isActive) {
            try {
                val st = async(Dispatchers.IO) { http("GET", "$base/status", ck) }
                val wf = async(Dispatchers.IO) { http("GET", "$base/wifi", ck) }
                val ev = async(Dispatchers.IO) { http("GET", "$base/events", ck) }
                val bm = async(Dispatchers.IO) { httpBitmap("$base/snapshot?t=${System.currentTimeMillis()}", ck) }
                val s = st.await(); val w = wf.await(); val e = ev.await(); val b = bm.await()
                if (s.code == 401) { cookie = null; connect(); break }
                ui = ui.copy(
                    status = if (s.code == 200) JSONObject(s.body) else ui.status,
                    wifi = if (w.code == 200) JSONObject(w.body) else ui.wifi,
                    events = if (e.code == 200) JSONObject(e.body).optJSONArray("events")?.let { a -> List(a.length()) { a.optString(it) } } ?: ui.events else ui.events,
                    bitmap = b ?: ui.bitmap)
            } catch (e: Exception) { ui = ui.copy(detail = "Poll: ${e.message}") }
            delay(2500)
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(background = Bg, surface = Panel, primary = Mint, onBackground = Color.White, onSurface = Color.White)) {
        Column(Modifier.fillMaxSize().background(Bg).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column { Text("VERDE PORTAL", fontSize = 26.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Text("HOME NODE · CAMERA · SIGNALS", color = Dim, fontSize = 11.sp, letterSpacing = 2.sp) }
                Pill(ui.phase, if (ui.phase == "LIVE") Mint else if (ui.phase == "WARNING") Red else Amber)
            }
            Text(ui.detail, color = Dim, fontSize = 13.sp)
            if (ui.fingerprint.isNotEmpty()) Text("Server fingerprint  ${ui.fingerprint}   Device  ${store.deviceId.take(8)}", color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)

            Box(Modifier.fillMaxWidth().aspectRatio(4f / 3f).clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)), contentAlignment = Alignment.Center) {
                val bmp = ui.bitmap
                if (bmp != null) Image(bmp.asImageBitmap(), "Verde camera", Modifier.fillMaxSize(), contentScale = ContentScale.Crop)
                else Text(if (ui.phase == "LIVE") "CAMERA LOADING…" else "CAMERA OFFLINE", color = Dim, letterSpacing = 2.sp)
                Text("● LIVE SNAPSHOT", color = Mint, fontSize = 11.sp, modifier = Modifier.align(Alignment.TopStart).padding(12.dp))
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
                    Text("PAIR THIS PHONE", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Text("Scan the pairing QR generated by install-portal.sh, or paste the node token once. It is stored Keystore-encrypted; after pairing, RSA handshake logs in automatically with no token sent.", color = Dim, fontSize = 13.sp)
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
