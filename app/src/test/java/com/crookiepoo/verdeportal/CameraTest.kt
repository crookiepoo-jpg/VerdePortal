package com.crookiepoo.verdeportal
import org.junit.Assert.*
import org.junit.Test
class CameraTest {
    @Test fun samsungOnly() {
        assertTrue(Allowlist.isAllowed("192.168.4.28"))
        assertTrue(Allowlist.isAllowed("100.68.211.98"))
        assertFalse(Allowlist.isAllowed("192.168.4.23"))
        assertFalse(Allowlist.isAllowed("10.0.0.9"))
    }
    @Test fun motionDiff() {
        val a = ByteArray(400) { 100.toByte() }; val b = ByteArray(400) { 100.toByte() }
        assertEquals(0.0, Motion.diffScore(a, b), 0.001)
        val c = ByteArray(400) { 127.toByte() }
        assertTrue(Motion.diffScore(a, c) > 0.05)
        assertEquals(0.0, Motion.diffScore(ByteArray(0), ByteArray(0)), 0.001)
        assertTrue(Motion.diffScore(byteArrayOf(0), byteArrayOf(127)) > 0.9)
    }
    @Test fun perfModes() {
        assertEquals(15, CamPerf.preset("boost").fps); assertEquals(55, CamPerf.preset("boost").quality)
        assertEquals(640, CamPerf.preset("boost").width); assertEquals(85, CamPerf.preset("quality").quality)
        assertEquals(10, CamPerf.preset("balanced").fps); assertEquals(10, CamPerf.preset("junk").fps)
    }
    @Test fun thermalThrottle() {
        assertEquals(15, CamPerf.effectiveFps("boost", 35.0, 93, true))
        assertEquals(5, CamPerf.effectiveFps("boost", 42.5, 93, true))
        assertEquals(3, CamPerf.effectiveFps("boost", 45.0, 93, true))
        assertEquals(3, CamPerf.effectiveFps("balanced", 35.0, 15, false))
        assertTrue(CamPerf.shouldAccept(1000, 0, 15)); assertFalse(CamPerf.shouldAccept(1030, 1000, 15)); assertTrue(CamPerf.shouldAccept(1070, 1000, 15))
    }
}
