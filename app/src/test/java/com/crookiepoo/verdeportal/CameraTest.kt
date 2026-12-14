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
        val a = ByteArray(400) { 100 }; val b = ByteArray(400) { 100 }
        assertEquals(0.0, Motion.diffScore(a, b), 0.001)
        val c = ByteArray(400) { 200 }
        assertTrue(Motion.diffScore(a, c) > 0.9)
    }
}
