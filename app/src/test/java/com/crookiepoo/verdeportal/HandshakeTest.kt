package com.crookiepoo.verdeportal
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Test
class HandshakeTest {
    @Test fun lanFirstTailnetFallback() {
        assertTrue(Endpoints.ALL[0].contains("192.168.4.26"))
        assertTrue(Endpoints.ALL[1].contains("100.86.112.88"))
        assertEquals("HOME LAN", Endpoints.label(Endpoints.ALL[0]))
        assertEquals("TAILNET / VPN", Endpoints.label(Endpoints.ALL[1]))
    }
    @Test fun samsungOnlyEndpoints() {
        assertTrue(Endpoints.ALL.none { it.contains("192.168.4.23") }) // TV never a portal endpoint
    }
    @Test fun canonStripsSignByte() {
        // BigInteger with top bit set encodes a leading 0x00 sign byte; canonical form strips it
        val v = java.math.BigInteger(byteArrayOf(0, -128, 1, 2))
        assertEquals(java.util.Base64.getEncoder().encodeToString(byteArrayOf(-128, 1, 2)), canonB64(v))
        assertEquals(canonB64(java.math.BigInteger("65537")), canonB64(java.math.BigInteger(byteArrayOf(0, 1, 0, 1))))
    }
    @Test fun tokenLoginValidator() {
        assertTrue(tokenLooksValid("a".repeat(64)))
        assertTrue(tokenLooksValid("AbC123-_+/=".repeat(6)))
        assertFalse(tokenLooksValid(null)); assertFalse(tokenLooksValid(""))
        assertFalse(tokenLooksValid("short")); assertFalse(tokenLooksValid("has space ".repeat(6)))
        assertFalse(tokenLooksValid("<redacted>"))
    }
    @Test fun hmacKnownVector() {
        // RFC 4231-style known answer for HMAC-SHA256("key", quick brown fox)
        assertEquals("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
            hmacHex("key", "The quick brown fox jumps over the lazy dog"))
    }
}
