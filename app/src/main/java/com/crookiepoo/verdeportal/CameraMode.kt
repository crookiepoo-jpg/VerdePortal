package com.crookiepoo.verdeportal

import android.content.Context
import android.content.Intent
import android.graphics.*
import android.os.Build
import androidx.camera.core.*
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay
import java.io.ByteArrayOutputStream
import java.net.NetworkInterface
import java.util.concurrent.Executors

object CamPerf {
    data class Preset(val mode:String,val fps:Int,val quality:Int,val width:Int,val height:Int)
    fun preset(mode:String):Preset = when(mode.lowercase()){
        "boost"->Preset("boost",15,55,640,480)
        "quality"->Preset("quality",5,85,1280,720)
        else->Preset("balanced",10,70,960,540)
    }
    // Thermal/battery guard: no true overclock; auto-throttle instead of cooking verde.
    fun effectiveFps(mode:String,tempC:Double,batteryPct:Int,charging:Boolean):Int{
        var fps=preset(mode).fps
        if(tempC>=44) fps=minOf(fps,3) else if(tempC>=42) fps=minOf(fps,5) else if(tempC>=40) fps=minOf(fps,8)
        if(!charging && batteryPct in 0..19) fps=minOf(fps,3) else if(!charging && batteryPct in 0..29) fps=minOf(fps,5)
        return fps
    }
    fun shouldAccept(now:Long,last:Long,fps:Int):Boolean = last==0L || now-last >= 1000L/fps.coerceIn(1,30)
}
object CamDetect {
    fun localIps(): List<String> = try {
        NetworkInterface.getNetworkInterfaces().toList().flatMap { it.inetAddresses.toList() }
            .mapNotNull { it.hostAddress }.filter { !it.contains(":") }
    } catch (e: Throwable) { emptyList() }

    // Auto-detect: verde old phone = camera; Samsung = viewer. Pref/intent can force.
    fun isCameraDevice(ctx: Context, force: Boolean): Boolean {
        if (force) return true
        val p = ctx.getSharedPreferences("verde", Context.MODE_PRIVATE)
        if (p.getBoolean("cam_mode", false)) return true
        val model = (Build.MODEL + " " + Build.DEVICE + " " + Build.MANUFACTURER).lowercase()
        if ("hotpepper" in model || "hpph" in model) return true
        val ips = localIps()
        return "192.168.4.26" in ips || "100.86.112.88" in ips
    }
}

private fun imageToJpeg(img: ImageProxy, quality: Int): Pair<ByteArray, ByteArray>? {
    return try {
        // YUV_420_888 -> NV21 respecting row/pixel strides (padded planes corrupt otherwise)
        val w = img.width; val h = img.height
        val nv21 = ByteArray(w * h * 3 / 2)
        val y = img.planes[0]
        for (row in 0 until h) {
            y.buffer.position(row * y.rowStride)
            y.buffer.get(nv21, row * w, w)
        }
        val luma = nv21.copyOfRange(0, w * h)
        var pos = w * h
        val v = img.planes[2]; val u = img.planes[1]
        for (row in 0 until h / 2) {
            for (col in 0 until w / 2) {
                nv21[pos++] = v.buffer.get(row * v.rowStride + col * v.pixelStride)
                nv21[pos++] = u.buffer.get(row * u.rowStride + col * u.pixelStride)
            }
        }
        val yuv = YuvImage(nv21, ImageFormat.NV21, img.width, img.height, null)
        val out = ByteArrayOutputStream()
        yuv.compressToJpeg(Rect(0, 0, img.width, img.height), quality, out)
        out.toByteArray() to luma
    } catch (e: Throwable) { null }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CameraScreen() {
    val ctx = LocalContext.current
    val owner = ctx as androidx.activity.ComponentActivity
    val prefs = remember { ctx.getSharedPreferences("verde", Context.MODE_PRIVATE) }
    var running by remember { mutableStateOf(FrameStore.running) }
    var facing by remember { mutableIntStateOf(prefs.getInt("cam_facing", CameraSelector.LENS_FACING_BACK)) }
    var quality by remember { mutableIntStateOf(prefs.getInt("cam_quality", 70)) }
    var fps by remember { mutableIntStateOf(prefs.getInt("cam_fps", 10)) }
    var camMode by remember { mutableStateOf(prefs.getString("cam_mode_perf", "balanced") ?: "balanced") }
    var camW by remember { mutableIntStateOf(prefs.getInt("cam_w", 960)) }
    var camH by remember { mutableIntStateOf(prefs.getInt("cam_h", 540)) }
    var status by remember { mutableStateOf("detecting camera…") }
    var frameAge by remember { mutableLongStateOf(-1) }
    var restarts by remember { mutableIntStateOf(0) }
    var bindTick by remember { mutableIntStateOf(0) }
    val previewView = remember { PreviewView(ctx) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    DisposableEffect(Unit) { onDispose { executor.shutdown() } }
    // Analyzer runs on a background executor: plain volatile fields, never Compose state off-main.
    val frameGate = remember { object { @Volatile var prevLuma: ByteArray? = null; @Volatile var lastFrameAt = 0L; @Volatile var lastMotionAlert = 0L } }

    fun startAll() {
        if (ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.CAMERA) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            status = "CAMERA permission needed — allow it, then tap START"
            (ctx as? android.app.Activity)?.requestPermissions(arrayOf(android.Manifest.permission.CAMERA), 9)
            return
        }
        prefs.edit().putBoolean("cam_mode", true).putBoolean("cam_autostart", true).apply()
        ContextCompat.startForegroundService(ctx, Intent(ctx, CamService::class.java))
        running = true; bindTick++
        status = "LIVE server :8789 · Samsung only"
        FrameStore.log("CAMERA", "started facing=$facing q=$quality fps=$fps")
    }
    fun stopAll() {
        prefs.edit().putBoolean("cam_autostart", false).apply()
        ctx.stopService(Intent(ctx, CamService::class.java))
        running = false; status = "STOPPED"
    }

    LaunchedEffect(Unit) {
        // Self-healing: auto-start if it was running before / first install on verde.
        if (prefs.getBoolean("cam_autostart", true)) startAll()
    }
    LaunchedEffect(bindTick, facing, quality, fps, camW, camH) {
        if (!running) return@LaunchedEffect
        val providerFuture = ProcessCameraProvider.getInstance(ctx)
        providerFuture.addListener({
            try {
                val provider = providerFuture.get()
                val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
                val analysis = ImageAnalysis.Builder()
                    .setTargetResolution(android.util.Size(camW, camH))
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                analysis.setAnalyzer(executor) { img ->
                  try {
                    val now = System.currentTimeMillis()
                    if (CamPerf.shouldAccept(now, frameGate.lastFrameAt, fps)) {
                        frameGate.lastFrameAt = now
                        imageToJpeg(img, quality)?.let { (jpeg, luma) ->
                            val prev = frameGate.prevLuma
                            if (prev != null) {
                                val score = Motion.diffScore(prev, luma)
                                FrameStore.motion = score
                                if (score > 0.08 && now - frameGate.lastMotionAlert > 60_000) {
                                    frameGate.lastMotionAlert = now; FrameStore.motionEvents++; FrameStore.lastMotion = now
                                    FrameStore.log("MOTION", "score %.3f".format(score))
                                }
                            }
                            frameGate.prevLuma = luma
                            FrameStore.jpeg = jpeg; FrameStore.ts = now
                        }
                    }
                  } catch (e: Throwable) { FrameStore.log("ERROR", "frame ${e.message}") }
                  finally { img.close() }
                }
                provider.unbindAll()
                provider.bindToLifecycle(owner, CameraSelector.Builder().requireLensFacing(facing).build(), preview, analysis)
                status = "LIVE :8789 · ${if (facing == CameraSelector.LENS_FACING_BACK) "rear" else "front"} · q$quality · ${fps}fps"
            } catch (e: Throwable) {
                status = "Camera bind failed: ${e.message} — retrying"
                FrameStore.log("ERROR", "bind ${e.message}")
            }
        }, ContextCompat.getMainExecutor(ctx))
    }
    LaunchedEffect(running) {
        // Watchdog: stale frame -> auto rebind camera (self-healing), visible restart count.
        while (running) {
            delay(3000)
            frameAge = if (FrameStore.ts == 0L) -1 else System.currentTimeMillis() - FrameStore.ts
            if (frameAge > 12000) {
                restarts++; status = "WATCHDOG restart #$restarts (frame stale ${frameAge}ms)"
                FrameStore.log("WATCHDOG", "rebind #$restarts")
                FrameStore.ts = System.currentTimeMillis() // grace period for rebind
                bindTick++
            }
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(background = Bg, surface = Panel, primary = Mint, onBackground = Color.White, onSurface = Color.White)) {
        Column(Modifier.fillMaxSize().background(Bg).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column {
                    Text("VERDE CAMERA", fontSize = 26.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                    Text("VERDE PORTAL · CAMERA MODE · NO MIC", color = Dim, fontSize = 11.sp, letterSpacing = 2.sp)
                }
                Pill(if (running) "● LIVE" else "STOPPED", if (running) Mint else Red)
            }
            Text(status, color = if (running) Mint else Amber, fontSize = 14.sp, fontWeight = FontWeight.Bold)
            Text("IPs ${CamDetect.localIps().joinToString()} · frame age ${if (frameAge < 0) "—" else "${frameAge}ms"} · clients ${FrameStore.clients} · motion ${"%.3f".format(FrameStore.motion)} (${FrameStore.motionEvents}) · watchdog restarts $restarts",
                color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            Box(Modifier.fillMaxWidth().aspectRatio(4f / 3f).clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp))) {
                AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
                Text("HOUSEHOLD CAMERA IN USE", color = Amber, fontSize = 11.sp, modifier = Modifier.padding(12.dp))
            }
            Button(onClick = { if (running) stopAll() else startAll() }, modifier = Modifier.fillMaxWidth().height(72.dp),
                colors = ButtonDefaults.buttonColors(containerColor = if (running) Red else Mint)) {
                Text(if (running) "■ STOP CAMERA" else "▶ START CAMERA", fontSize = 20.sp, fontWeight = FontWeight.Bold)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(onClick = {
                    facing = if (facing == CameraSelector.LENS_FACING_BACK) CameraSelector.LENS_FACING_FRONT else CameraSelector.LENS_FACING_BACK
                    prefs.edit().putInt("cam_facing", facing).apply(); if (running) bindTick++
                }, modifier = Modifier.weight(1f)) { Text("Switch camera") }
                OutlinedButton(onClick = { bindTick++; status = "Manual camera restart…" }, modifier = Modifier.weight(1f)) { Text("Restart camera") }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("boost","balanced","quality").forEach { m ->
                    FilterChip(selected = camMode == m, onClick = { val pr=CamPerf.preset(m); camMode=m; fps=pr.fps; quality=pr.quality; camW=pr.width; camH=pr.height; prefs.edit().putString("cam_mode_perf",m).putInt("cam_fps",fps).putInt("cam_quality",quality).putInt("cam_w",camW).putInt("cam_h",camH).apply(); if (running) bindTick++ }, label = { Text(m.uppercase()) })
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(50, 70, 85).forEach { q ->
                    FilterChip(selected = quality == q, onClick = { quality = q; prefs.edit().putInt("cam_quality", q).apply(); if (running) bindTick++ }, label = { Text("Q$q") })
                }
                listOf(5, 10, 15).forEach { f ->
                    FilterChip(selected = fps == f, onClick = { fps = f; prefs.edit().putInt("cam_fps", f).apply(); if (running) bindTick++ }, label = { Text("${f}fps") })
                }
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp)) {
                Text("SAMSUNG-ONLY STREAM", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                Text("LAN http://192.168.4.26:8789/stream.mjpg\nTailnet http://100.86.112.88:8789/stream.mjpg\nSnapshot /snapshot.jpg · Status /status · Health /health\nUnknown device = 403 + intrusion alert to Samsung. Tell household camera is here.", color = Dim, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).border(1.dp, Line, RoundedCornerShape(16.dp)).padding(16.dp)) {
                Text("EVENTS", fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                if (FrameStore.events.isEmpty()) Text("No events yet", color = Dim)
                else FrameStore.events.take(12).forEach { Text(it, color = Dim, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
            }
        }
    }
}
