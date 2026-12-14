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

    @Test fun mjpegHeaderValid() {
        val h = MjpegParser.parseHeader("\r\n--verdecamframe\r\nContent-Type: image/jpeg\r\nContent-Length: 54321\r\nX-Frame-Ts: 123456789\r\n\r\n")
        assertEquals(54321, h!!.contentLength); assertEquals(123456789L, h.frameTs)
    }
    @Test fun mjpegHeaderMalformedRejected() {
        // missing boundary / missing length / garbage length / negative / zero / huge / duplicate / wrong type / oversized header
        assertNull(MjpegParser.parseHeader("Content-Length: 5000\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Type: image/jpeg\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: abc\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: -5\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: 0\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: 9999999\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: 5000\r\nContent-Length: 6000\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\nContent-Length: 12x34\r\n\r\n"))
        assertNull(MjpegParser.parseHeader("--frame\r\n" + "X-Pad: " + "a".repeat(3000) + "\r\nContent-Length: 5000\r\n\r\n"))
        assertNull(MjpegParser.parseHeader(""))
        assertNull(MjpegParser.parseHeader("garbage without colons\r\n\r\n"))
    }
    @Test fun mjpegJpegMarkersAndDimensions() {
        val good = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 0xFF.toByte(), 0xD9.toByte())
        assertTrue(MjpegParser.looksLikeJpeg(good, good.size))
        assertFalse(MjpegParser.looksLikeJpeg(byteArrayOf(1, 2, 3, 4), 4))
        assertFalse(MjpegParser.looksLikeJpeg(good, 3))
        assertFalse(MjpegParser.looksLikeJpeg(good, 999))
        assertTrue(MjpegParser.dimensionsSafe(1280, 720))
        assertFalse(MjpegParser.dimensionsSafe(0, 720))
        assertFalse(MjpegParser.dimensionsSafe(8000, 8000))
        assertFalse(MjpegParser.dimensionsSafe(-1, -1))
        assertEquals(1, MjpegParser.sampleSize(640, 480))
        assertTrue(MjpegParser.sampleSize(4000, 3000) >= 2)
    }
}
