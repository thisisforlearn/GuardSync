package com.guardsync.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

/**
 * Structural tests for the pure-Kotlin QR encoder. These cannot prove the payload is readable
 * by themselves; [QrDecoderZxingTest] proves that by decoding the rendered modules with ZXing.
 */
class QrEncoderTest {

    private val allEcc = listOf(QrEcc.LOW, QrEcc.MEDIUM, QrEcc.QUARTILE, QrEcc.HIGH)

    @Test
    fun emptyTextIsValid() = assertStructure("", QrEcc.LOW)

    @Test
    fun shortTextIsValid() = assertStructure("HELLO", QrEcc.MEDIUM)

    @Test
    fun mediumTextIsValid() =
        assertStructure("guardsync-pair:v1:" + "A".repeat(120), QrEcc.QUARTILE)

    @Test
    fun allEccLevelsAreValid() {
        val text = "The quick brown fox jumps over the lazy dog 0123456789"
        for (ecc in allEcc) assertStructure(text, ecc)
    }

    @Test
    fun encodingIsDeterministic() {
        val text = "deterministic QR payload 12345"
        for (ecc in allEcc) {
            assertSameMatrix(QrEncoder.encode(text, ecc), QrEncoder.encode(text, ecc))
        }
    }

    @Test
    fun largerTextSelectsLargerVersion() {
        val small = QrEncoder.encode("x", QrEcc.MEDIUM)
        val large = QrEncoder.encode("x".repeat(500), QrEcc.MEDIUM)
        assertTrue("${large.size} should exceed ${small.size}", large.size > small.size)
    }

    @Test
    fun higherEccNeverShrinksVersion() {
        val text = "x".repeat(200)
        val low = QrEncoder.encode(text, QrEcc.LOW)
        val high = QrEncoder.encode(text, QrEcc.HIGH)
        assertTrue("${high.size} >= ${low.size}", high.size >= low.size)
        assertNotEquals(low.toAscii(), high.toAscii())
    }

    @Test
    fun tooLargeDataRejected() {
        assertThrows(QrPairingException.TooLarge::class.java) {
            QrEncoder.encodeBytes(ByteArray(QrEncoder.MAX_DATA_BYTES + 1), QrEcc.LOW)
        }
    }

    @Test
    fun maxDataAtLowFitsLargestVersion() {
        val m = QrEncoder.encodeBytes(ByteArray(QrEncoder.MAX_DATA_BYTES), QrEcc.LOW)
        assertEquals(177, m.size)
    }

    @Test
    fun rawModuleCountsMatchIsoTables() {
        // Version 1: 26 total codewords -> 208 raw data modules.
        assertEquals(26, QrEncoder.numRawDataModules(1) / 8)
        // Version 40: 3706 total codewords (RS_BLOCKS sums agree across ECC levels).
        assertEquals(3706, QrEncoder.numRawDataModules(40) / 8)
        for (ecc in allEcc) {
            var total = 0
            val info = RS_BLOCKS[39][ecc.ordinal4]
            var i = 0
            while (i < info.size) {
                total += info[i] * info[i + 1]
                i += 3
            }
            assertEquals("v40 total codewords for $ecc", 3706, total)
        }
    }

    // ---------- helpers ----------

    private fun assertStructure(text: String, ecc: QrEcc) {
        val m = QrEncoder.encode(text, ecc)
        assertTrue("size ${m.size} in 21..177", m.size in 21..177)
        assertEquals("size must be 17 + 4*version", 0, (m.size - 17) % 4)
        assertFinder(m, 3, 3)
        assertFinder(m, m.size - 4, 3)
        assertFinder(m, 3, m.size - 4)
        // timing patterns alternate, dark on even coordinates
        for (i in 8 until m.size - 8) {
            assertEquals("timing row at $i", i % 2 == 0, m.isDark(i, 6))
            assertEquals("timing col at $i", i % 2 == 0, m.isDark(6, i))
        }
        // separators around the top-left finder are light
        for (i in 0..7) {
            assertFalse("separator row at $i", m.isDark(i, 7))
            assertFalse("separator col at $i", m.isDark(7, i))
        }
        // fixed dark module
        assertTrue("dark module", m.isDark(8, m.size - 8))
    }

    private fun assertFinder(m: QrMatrix, cx: Int, cy: Int) {
        for (dy in -3..3) {
            for (dx in -3..3) {
                val x = cx + dx
                val y = cy + dy
                if (x !in 0 until m.size || y !in 0 until m.size) continue
                val dist = maxOf(abs(dx), abs(dy))
                assertEquals("finder($cx,$cy) at($x,$y) dist=$dist", dist != 2, m.isDark(x, y))
            }
        }
    }

    private fun assertSameMatrix(a: QrMatrix, b: QrMatrix) {
        assertEquals(a.size, b.size)
        for (y in 0 until a.size) {
            for (x in 0 until a.size) {
                assertEquals("($x,$y)", a.isDark(x, y), b.isDark(x, y))
            }
        }
    }
}
