package com.guardsync.keystore

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM tests for the structural `GSK1` contract: magic, blob/envelope version, the
 * minimum-length boundary, the generic failure message and best-effort wiping.
 *
 * [GSK1.isGSK1] deliberately does not verify the AES-256-GCM-SIV tag (that needs the Rust
 * `guardsync` key), so neither do these tests - a structurally valid header is all they claim.
 */
class GSK1Test {

    /** A structurally valid header: magic + blob version + salt + envelope version + nonce + tag. */
    private fun structuralBlob(size: Int = GSK1.MIN_BLOB_LENGTH): ByteArray =
        ByteArray(size).also { out ->
            GSK1.MAGIC.copyInto(out, 0)
            out[GSK1.MAGIC_LENGTH] = GSK1.BLOB_VERSION
            out[GSK1.MAGIC_LENGTH + GSK1.BLOB_VERSION_LENGTH + GSK1.SALT_LENGTH] =
                GSK1.ENVELOPE_VERSION
        }

    // ---------- length boundary ----------

    @Test
    fun acceptsMinimumLengthBlob() {
        assertTrue(GSK1.isGSK1(structuralBlob(GSK1.MIN_BLOB_LENGTH)))
    }

    @Test
    fun acceptsBlobWithCiphertext() {
        assertTrue(GSK1.isGSK1(structuralBlob(GSK1.MIN_BLOB_LENGTH + 64)))
    }

    @Test
    fun rejectsEmptyBlob() {
        assertFalse(GSK1.isGSK1(ByteArray(0)))
    }

    @Test
    fun rejectsOneByteBelowMinimumLength() {
        assertFalse(GSK1.isGSK1(structuralBlob(GSK1.MIN_BLOB_LENGTH - 1)))
    }

    // ---------- magic / versions ----------

    @Test
    fun rejectsWrongMagic() {
        val badMagic = structuralBlob().also { it[0] = 'X'.code.toByte() }
        assertFalse(GSK1.isGSK1(badMagic))

        // The outer wrapped magic must never be accepted as an inner GSK1 blob.
        val wrappedLooking = structuralBlob().also {
            "GWK1".toByteArray(Charsets.US_ASCII).copyInto(it, 0)
        }
        assertFalse(GSK1.isGSK1(wrappedLooking))
    }

    @Test
    fun rejectsWrongBlobVersion() {
        val blob = structuralBlob().also {
            it[GSK1.MAGIC_LENGTH] = (GSK1.BLOB_VERSION + 1).toByte()
        }
        assertFalse(GSK1.isGSK1(blob))
    }

    @Test
    fun rejectsWrongEnvelopeVersion() {
        val offset = GSK1.MAGIC_LENGTH + GSK1.BLOB_VERSION_LENGTH + GSK1.SALT_LENGTH
        val blob = structuralBlob().also {
            it[offset] = (GSK1.ENVELOPE_VERSION + 1).toByte()
        }
        assertFalse(GSK1.isGSK1(blob))
    }

    @Test
    fun magicIsAsciiGsk1() {
        assertEquals("GSK1", GSK1.MAGIC_STRING)
        assertEquals(GSK1.MAGIC_LENGTH, GSK1.MAGIC.size)
        assertArrayEquals("GSK1".toByteArray(Charsets.US_ASCII), GSK1.MAGIC)
    }

    @Test
    fun magicAccessorReturnsDefensiveCopy() {
        val magic = GSK1.MAGIC
        magic.fill(0)
        assertArrayEquals("GSK1".toByteArray(Charsets.US_ASCII), GSK1.MAGIC)
    }

    // ---------- requireGSK1 ----------

    @Test
    fun requireGSK1ReturnsTheBlobWhenValid() {
        val blob = structuralBlob()
        assertSame(blob, GSK1.requireGSK1(blob))
    }

    @Test
    fun requireGSK1RejectsWithGenericMessageAndNoSecretBytes() {
        val marker = "TOP-SECRET-MARKER-42"
        val blob = marker.toByteArray(Charsets.US_ASCII) + ByteArray(GSK1.MIN_BLOB_LENGTH)

        val error = assertThrows(IllegalArgumentException::class.java) { GSK1.requireGSK1(blob) }

        assertEquals("not a GSK1 v1 blob (bad magic/version/length)", error.message)
        assertFalse(error.message.orEmpty().contains(marker))
    }

    // ---------- wipe ----------

    @Test
    fun wipeZeroesTheBuffer() {
        val buffer = ByteArray(97) { 0x5A }
        GSK1.wipe(buffer)
        assertArrayEquals(ByteArray(97), buffer)
    }

    @Test
    fun wipeAcceptsNull() {
        GSK1.wipe(null) // must not throw
    }
}
