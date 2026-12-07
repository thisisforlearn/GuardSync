package com.guardsync.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * End-to-end proof of the scan pipeline on the JVM: [QrEncoder] builds the modules, the test
 * renders them to a tightly-packed 8-bit luminance frame (with quiet zone), and [QrDecoderZxing]
 * must recover the exact original text. This crosses two independent implementations
 * (ours + ZXing), so it proves the encoder output is real, readable QR.
 */
class QrDecoderZxingTest {

    private val decoder = QrDecoderZxing()

    @Test
    fun decodesShortText() = assertRoundtrip("HELLO")

    @Test
    fun decodesMediumText() = assertRoundtrip("guardsync-pair:v1:" + "A".repeat(120))

    @Test
    fun decodesAcrossEccLevels() {
        val text = "The quick brown fox jumps over the lazy dog 0123456789"
        for (ecc in listOf(QrEcc.LOW, QrEcc.MEDIUM, QrEcc.QUARTILE, QrEcc.HIGH)) {
            assertRoundtrip(text, ecc)
        }
    }

    @Test
    fun decodesSealedPairingPayload() {
        val key = PairingKey.fromBytes(ByteArray(32) { it.toByte() })
        val payload = QrPairing.newPayload(
            deviceId = "device-1",
            deviceName = "Phone",
            identityPublic = ByteArray(32) { it.toByte() },
            ephemeralPublic = ByteArray(32) { (255 - it).toByte() },
            createdUnix = 1_700_000_000L,
            expirySecs = 3600L,
        )
        val pairingId = QrPairing.pairingId(
            ByteArray(32) { it.toByte() },
            ByteArray(32) { (255 - it).toByte() },
        )
        val qr = QrPairing.sealToQr(payload, key, pairingId)
        assertRoundtrip(qr)
    }

    @Test
    fun rejectsInvalidArguments() {
        assertNull(decoder.decode(ByteArray(0), 0, 0))
        assertNull(decoder.decode(ByteArray(0), -1, 5))
        assertNull(decoder.decode(ByteArray(10), 3, 4)) // width*height != size
        // Buffer size matches width*height, so only the per-side cap can reject these.
        assertNull(decoder.decode(ByteArray(8193), 8193, 1))
        assertNull(decoder.decode(ByteArray(8193), 1, 8193))
        assertNull(decoder.decode(ByteArray(4), 2, 2)) // uniformly dark: no QR
    }

    @Test
    fun returnsNullForNoise() {
        var state = 0x12345678
        fun next(): Int {
            state = state * 1103515245 + 12345
            return state ushr 16
        }
        val w = 96
        val h = 96
        val noise = ByteArray(w * h) { (next() and 0xFF).toByte() }
        assertNull(decoder.decode(noise, w, h))
    }

    // ---------- helpers ----------

    private fun assertRoundtrip(text: String, ecc: QrEcc = QrEcc.MEDIUM, scale: Int = 4, quiet: Int = 4) {
        val matrix = QrEncoder.encode(text, ecc)
        val dim = (matrix.size + quiet * 2) * scale
        val luma = ByteArray(dim * dim) { 255.toByte() } // white
        for (y in 0 until matrix.size) {
            for (x in 0 until matrix.size) {
                if (!matrix.isDark(x, y)) continue
                for (dy in 0 until scale) {
                    for (dx in 0 until scale) {
                        luma[((y + quiet) * scale + dy) * dim + (x + quiet) * scale + dx] = 0 // black
                    }
                }
            }
        }
        assertEquals(text, decoder.decode(luma, dim, dim))
    }
}
