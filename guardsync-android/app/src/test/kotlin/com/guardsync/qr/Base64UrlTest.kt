package com.guardsync.qr

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** RFC 4648 §5 (base64url, no padding) vectors plus strict-decoder rejection cases. */
class Base64UrlTest {

    @Test
    fun encodesRfc4648Vectors() {
        assertEquals("", Base64Url.encode("".toByteArray()))
        assertEquals("Zg", Base64Url.encode("f".toByteArray()))
        assertEquals("Zm8", Base64Url.encode("fo".toByteArray()))
        assertEquals("Zm9v", Base64Url.encode("foo".toByteArray()))
        assertEquals("Zm9vYg", Base64Url.encode("foob".toByteArray()))
        assertEquals("Zm9vYmE", Base64Url.encode("fooba".toByteArray()))
        assertEquals("Zm9vYmFy", Base64Url.encode("foobar".toByteArray()))
    }

    @Test
    fun encodesUrlSafeAlphabet() {
        assertEquals("AA", Base64Url.encode(byteArrayOf(0x00)))
        assertEquals("_w", Base64Url.encode(byteArrayOf(0xFF.toByte())))
        assertEquals("-_8", Base64Url.encode(byteArrayOf(0xFB.toByte(), 0xFF.toByte())))
        assertEquals("AAAA", Base64Url.encode(ByteArray(3)))
    }

    @Test
    fun decodesRfc4648Vectors() {
        assertArrayEquals("".toByteArray(), Base64Url.decode(""))
        assertArrayEquals("f".toByteArray(), Base64Url.decode("Zg"))
        assertArrayEquals("fo".toByteArray(), Base64Url.decode("Zm8"))
        assertArrayEquals("foo".toByteArray(), Base64Url.decode("Zm9v"))
        assertArrayEquals("foob".toByteArray(), Base64Url.decode("Zm9vYg"))
        assertArrayEquals("fooba".toByteArray(), Base64Url.decode("Zm9vYmE"))
        assertArrayEquals("foobar".toByteArray(), Base64Url.decode("Zm9vYmFy"))
    }

    @Test
    fun roundtripsEveryLengthAndByteValue() {
        val data = ByteArray(256) { it.toByte() }
        for (len in 0..data.size) {
            val slice = data.copyOf(len)
            assertArrayEquals(slice, Base64Url.decode(Base64Url.encode(slice)))
        }
    }

    @Test
    fun decodesLargeCanonicalInput() {
        val encoded = "A".repeat(64 * 1024)
        val decoded = Base64Url.decode(encoded)
        assertEquals(64 * 1024 * 3 / 4, decoded.size)
        assertEquals(0.toByte(), decoded[0])
        assertEquals(0.toByte(), decoded[decoded.size - 1])
    }

    @Test
    fun rejectsPadding() {
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Zg==") }
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Zg=") }
    }

    @Test
    fun rejectsInvalidCharacters() {
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Z+") }
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Z/") }
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Z é") }
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Zg\n") }
    }

    @Test
    fun rejectsImpossibleLength() {
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("A") }
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("AAAAA") }
    }

    @Test
    fun rejectsNonCanonicalTrailingBits() {
        // "Zh" decodes 'f' but leaves nonzero leftover bits; canonical form is "Zg".
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Zh") }
        // "Zm9" would decode "fo" but its last 2 bits are nonzero; canonical form is "Zm8".
        assertThrows(IllegalArgumentException::class.java) { Base64Url.decode("Zm9") }
    }
}
