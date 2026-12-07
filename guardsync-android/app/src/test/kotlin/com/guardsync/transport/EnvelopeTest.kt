package com.guardsync.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for [Envelope]: roundtrip, tamper, wrong key, truncation, oversize,
 * version/magic checks, counter replay, timestamp skew, and exception hygiene.
 */
class EnvelopeTest {

    private val key = ByteArray(Envelope.KEY_LEN) { ((it * 7) + 3).toByte() }
    private val otherKey = ByteArray(Envelope.KEY_LEN) { ((it * 11) + 5).toByte() }

    private fun open(
        envelope: ByteArray,
        guard: ReplayGuard = ReplayGuard(),
        now: Long = 1_000L,
        skew: Long = 60L,
        k: ByteArray = key,
    ): ByteArray = Envelope.open(k, envelope, now, skew, guard)

    // ------------------------------------------------------------------ roundtrip

    @Test
    fun roundTripReturnsPlaintext() {
        val plaintext = "hello courier".toByteArray()
        val envelope = Envelope.seal(key, plaintext, counter = 7L, createdUnix = 1_000L)
        assertArrayEquals(plaintext, open(envelope))
    }

    @Test
    fun roundTripEmptyPlaintext() {
        val envelope = Envelope.seal(key, ByteArray(0), counter = 1L, createdUnix = 1_000L)
        assertEquals(Envelope.MIN_ENVELOPE_BYTES, envelope.size)
        assertArrayEquals(ByteArray(0), open(envelope))
    }

    @Test
    fun roundTripMaximumPlaintext() {
        val plaintext = ByteArray(Envelope.MAX_PLAINTEXT_BYTES) { (it % 251).toByte() }
        val envelope = Envelope.seal(key, plaintext, counter = 1L, createdUnix = 1_000L)
        assertEquals(Envelope.MAX_ENVELOPE_BYTES, envelope.size)
        assertArrayEquals(plaintext, open(envelope))
    }

    @Test
    fun freshNoncePerMessage() {
        val first = Envelope.seal(key, "same".toByteArray(), 1L, 1_000L)
        val second = Envelope.seal(key, "same".toByteArray(), 1L, 1_000L)
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun looksSealedMatchesOnlyValidEnvelopes() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        assertTrue(Envelope.looksSealed(envelope))
        assertFalse(Envelope.looksSealed("GST1plain".toByteArray()))
        assertFalse(Envelope.looksSealed(ByteArray(0)))
        val badVersion = envelope.copyOf().also { it[4] = 2 }
        assertFalse(Envelope.looksSealed(badVersion))
    }

    // ------------------------------------------------------------------ seal validation

    @Test
    fun sealRejectsOversizePlaintext() {
        assertThrows(EnvelopeException.TooLarge::class.java) {
            Envelope.seal(key, ByteArray(Envelope.MAX_PLAINTEXT_BYTES + 1), 1L, 1_000L)
        }
    }

    @Test
    fun sealRejectsNegativeCounterAndTimestamp() {
        assertThrows(EnvelopeException.InvalidArgument::class.java) {
            Envelope.seal(key, "x".toByteArray(), -1L, 1_000L)
        }
        assertThrows(EnvelopeException.InvalidArgument::class.java) {
            Envelope.seal(key, "x".toByteArray(), 1L, -1L)
        }
    }

    @Test
    fun sealRejectsReservedMaxCounter() {
        // A single MAX envelope would make every later counter a replay: reserve it.
        assertThrows(EnvelopeException.InvalidArgument::class.java) {
            Envelope.seal(key, "x".toByteArray(), Long.MAX_VALUE, 1_000L)
        }
    }

    @Test
    fun rejectsWrongKeyLength() {
        assertThrows(EnvelopeException.InvalidKey::class.java) {
            Envelope.seal(ByteArray(31), "x".toByteArray(), 1L, 1_000L)
        }
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        assertThrows(EnvelopeException.InvalidKey::class.java) {
            open(envelope, k = ByteArray(16))
        }
    }

    // ------------------------------------------------------------------ open: structure

    @Test
    fun openRejectsTruncatedEnvelope() {
        val envelope = Envelope.seal(key, "0123456789".toByteArray(), 1L, 1_000L)
        // Losing part of the tag is an authentication failure.
        assertThrows(EnvelopeException.Auth::class.java) { open(envelope.copyOf(envelope.size - 1)) }
        // Losing the whole header is malformed.
        assertThrows(EnvelopeException.Malformed::class.java) { open(envelope.copyOf(10)) }
    }

    @Test
    fun openRejectsOversizeEnvelope() {
        val oversize = ByteArray(Envelope.MAX_ENVELOPE_BYTES + 1)
        "GST1".toByteArray().copyInto(oversize)
        oversize[4] = Envelope.VERSION.toByte()
        assertThrows(EnvelopeException.Malformed::class.java) { open(oversize) }
    }

    @Test
    fun openRejectsBadMagic() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        envelope[0] = 'X'.code.toByte()
        assertThrows(EnvelopeException.Malformed::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsUnsupportedVersion() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        envelope[4] = 2
        assertThrows(EnvelopeException.UnsupportedVersion::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsNegativeHeaderFields() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        // Counter top bit set: interpreted as a negative Long and rejected as malformed.
        envelope[5] = 0x80.toByte()
        assertThrows(EnvelopeException.Malformed::class.java) { open(envelope) }
        // Same for the creation timestamp (offset 13 is its most-significant byte).
        val negativeTime = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        negativeTime[13] = 0x80.toByte()
        assertThrows(EnvelopeException.Malformed::class.java) { open(negativeTime) }
    }

    // ------------------------------------------------------------------ open: auth

    @Test
    fun openRejectsTamperedCiphertext() {
        val envelope = Envelope.seal(key, "secret message".toByteArray(), 1L, 1_000L)
        envelope[envelope.size - 1] = (envelope[envelope.size - 1].toInt() xor 1).toByte()
        assertThrows(EnvelopeException.Auth::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsTamperedCounter() {
        val envelope = Envelope.seal(key, "secret message".toByteArray(), 1L, 1_000L)
        envelope[5] = (envelope[5].toInt() xor 1).toByte()
        assertThrows(EnvelopeException.Auth::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsTamperedTimestamp() {
        val envelope = Envelope.seal(key, "secret message".toByteArray(), 1L, 1_000L)
        // Least-significant byte: 1000 -> 1001, still inside the skew window, so the
        // GCM tag (AAD binds createdUnix) must be what rejects it.
        envelope[20] = (envelope[20].toInt() xor 1).toByte()
        assertThrows(EnvelopeException.Auth::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsTimestampFarOutsideSkewBeforeAuth() {
        val envelope = Envelope.seal(key, "secret message".toByteArray(), 1L, 1_000L)
        // Most-significant byte: the skew check runs first (cheap DoS bound) and rejects.
        envelope[13] = (envelope[13].toInt() xor 1).toByte()
        assertThrows(EnvelopeException.ClockSkew::class.java) { open(envelope) }
    }

    @Test
    fun openRejectsWrongKey() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        assertThrows(EnvelopeException.Auth::class.java) { open(envelope, k = otherKey) }
    }

    // ------------------------------------------------------------------ replay

    @Test
    fun replayOfSameEnvelopeRejected() {
        val guard = ReplayGuard()
        val envelope = Envelope.seal(key, "x".toByteArray(), 5L, 1_000L)
        open(envelope, guard)
        assertThrows(EnvelopeException.Replay::class.java) { open(envelope, guard) }
    }

    @Test
    fun counterOutsideWindowRejected() {
        val guard = ReplayGuard(windowSize = 4)
        open(Envelope.seal(key, "a".toByteArray(), 10L, 1_000L), guard)
        assertThrows(EnvelopeException.Replay::class.java) {
            open(Envelope.seal(key, "b".toByteArray(), 6L, 1_000L), guard)
        }
    }

    @Test
    fun outOfOrderCounterInsideWindowAccepted() {
        val guard = ReplayGuard()
        open(Envelope.seal(key, "newer".toByteArray(), 10L, 1_000L), guard)
        open(Envelope.seal(key, "older".toByteArray(), 9L, 1_000L), guard)
        assertThrows(EnvelopeException.Replay::class.java) {
            open(Envelope.seal(key, "older again".toByteArray(), 9L, 1_000L), guard)
        }
    }

    @Test
    fun independentGuardsAcceptTheSameEnvelope() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 5L, 1_000L)
        open(envelope, ReplayGuard())
        open(envelope, ReplayGuard())
    }

    @Test
    fun replayGuardStateSurvivesSnapshotRestore() {
        val guard = ReplayGuard()
        val macKey = ByteArray(32) { (it * 13 + 1).toByte() }
        val first = Envelope.seal(key, "one".toByteArray(), 5L, 1_000L)
        val second = Envelope.seal(key, "two".toByteArray(), 6L, 1_000L)
        open(first, guard)
        val restored = ReplayGuard().also {
            it.restore(guard.snapshot(macKey), macKey, nowUnix = 1_000L)
        }
        assertThrows(EnvelopeException.Replay::class.java) { open(first, restored) }
        assertArrayEquals("two".toByteArray(), open(second, restored))
    }

    // ------------------------------------------------------------------ skew

    @Test
    fun futureTimestampRejected() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 10_000L)
        assertThrows(EnvelopeException.ClockSkew::class.java) { open(envelope, now = 10_061L, skew = 60L) }
    }

    @Test
    fun staleTimestampRejected() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 10_000L)
        assertThrows(EnvelopeException.ClockSkew::class.java) { open(envelope, now = 9_939L, skew = 60L) }
    }

    @Test
    fun skewBoundaryAccepted() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 10_000L)
        assertArrayEquals("x".toByteArray(), open(envelope, now = 10_060L, skew = 60L))
        assertArrayEquals("x".toByteArray(), open(envelope, now = 9_940L, skew = 60L))
    }

    @Test
    fun invalidNowOrSkewRejected() {
        val envelope = Envelope.seal(key, "x".toByteArray(), 1L, 1_000L)
        assertThrows(EnvelopeException.InvalidArgument::class.java) { open(envelope, now = -1L) }
        assertThrows(EnvelopeException.InvalidArgument::class.java) {
            open(envelope, now = Long.MAX_VALUE)
        }
        assertThrows(EnvelopeException.InvalidArgument::class.java) { open(envelope, skew = -1L) }
    }

    // ------------------------------------------------------------------ no oracle

    @Test
    fun exceptionsNeverContainKeyOrPlaintext() {
        val marker = "SECRET-PLAINTEXT-MARKER"
        val envelope = Envelope.seal(key, marker.toByteArray(), 1L, 1_000L)
        val failure = assertThrows(EnvelopeException.Auth::class.java) { open(envelope, k = otherKey) }
        val message = failure.message.orEmpty()
        assertFalse(message.contains(marker))
        assertFalse(message.contains(hex(key)))
        assertFalse(message.contains(hex(envelope)))
    }

    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1) }
}
