package com.guardsync.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * JVM tests for [ReplayGuard]: replay rejection, window behavior, sender capacity,
 * clock rollback bound, reserved `Long.MAX_VALUE`, keyed snapshot/restore integrity and
 * validation, and thread safety.
 */
class ReplayGuardTest {

    private val key = ByteArray(32) { it.toByte() }
    private val otherKey = ByteArray(32) { (it + 1).toByte() }
    private val macKey = ByteArray(32) { (it * 5 + 1).toByte() }
    private val otherMacKey = ByteArray(32) { (it * 3 + 2).toByte() }

    @Test
    fun acceptsFirstCounter() {
        assertTrue(ReplayGuard().checkAndRecord(key, 1L, 100L))
    }

    @Test
    fun rejectsDuplicateCounter() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertFalse(guard.checkAndRecord(key, 1L, 100L))
    }

    @Test
    fun acceptsNewerCounter() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertTrue(guard.checkAndRecord(key, 2L, 100L))
    }

    @Test
    fun outOfOrderInsideWindowAcceptedExactlyOnce() {
        val guard = ReplayGuard(windowSize = 8)
        assertTrue(guard.checkAndRecord(key, 5L, 100L))
        assertTrue(guard.checkAndRecord(key, 4L, 100L))
        assertFalse(guard.checkAndRecord(key, 4L, 100L))
    }

    @Test
    fun lateNeverSeenCounterBelowHighestIsAcceptedByDesign() {
        // Documents the explicit trade-off: the window tolerates reordering, so a late
        // counter that was never seen is accepted even though it is below `highest`.
        // Callers wanting strict monotonicity reject `counter <= highestCounter(key)`.
        val guard = ReplayGuard(windowSize = 8)
        assertTrue(guard.checkAndRecord(key, 10L, 100L))
        assertTrue(guard.checkAndRecord(key, 7L, 100L))
        assertFalse(guard.checkAndRecord(key, 7L, 100L))
    }

    @Test
    fun counterOlderThanWindowRejected() {
        val guard = ReplayGuard(windowSize = 4)
        assertTrue(guard.checkAndRecord(key, 10L, 100L))
        // Window is (10 - 4, 10] = (6, 10]: 6 is too old, 7 is still acceptable.
        assertFalse(guard.checkAndRecord(key, 6L, 100L))
        assertTrue(guard.checkAndRecord(key, 7L, 100L))
    }

    @Test
    fun advancingWindowForgetsOldCounters() {
        val guard = ReplayGuard(windowSize = 4)
        assertTrue(guard.checkAndRecord(key, 10L, 100L))
        assertTrue(guard.checkAndRecord(key, 20L, 100L))
        assertFalse(guard.checkAndRecord(key, 10L, 100L))
    }

    @Test
    fun senderCapacityIsEnforcedWithoutEviction() {
        val guard = ReplayGuard(maxSenders = 2)
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertTrue(guard.checkAndRecord(otherKey, 1L, 100L))
        assertFalse(guard.checkAndRecord(ByteArray(32) { 9 }, 1L, 100L))
        // Existing senders keep working.
        assertTrue(guard.checkAndRecord(key, 2L, 100L))
    }

    @Test
    fun keyContentIdentifiesSenderWithinOneGuard() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertFalse(guard.checkAndRecord(key.copyOf(), 1L, 100L))
    }

    @Test
    fun separateGuardInstancesDoNotShareState() {
        val first = ReplayGuard()
        val second = ReplayGuard()
        assertTrue(first.checkAndRecord(key, 1L, 100L))
        assertTrue(second.checkAndRecord(key, 1L, 100L))
        assertFalse(first.checkAndRecord(key, 1L, 100L))
    }

    @Test
    fun rejectsInvalidInput() {
        val guard = ReplayGuard()
        assertFalse(guard.checkAndRecord(ByteArray(0), 1L, 100L))
        assertFalse(guard.checkAndRecord(key, -1L, 100L))
        assertFalse(guard.checkAndRecord(key, 1L, -1L))
    }

    @Test
    fun rejectsReservedMaxCounterWithoutPoisoningStream() {
        val guard = ReplayGuard()
        assertFalse(guard.checkAndRecord(key, Long.MAX_VALUE, 100L))
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertFalse(guard.checkAndRecord(key, Long.MAX_VALUE, 100L))
        // The stream remains usable: MAX was never recorded as `highest`.
        assertTrue(guard.checkAndRecord(key, 2L, 100L))
    }

    @Test
    fun rejectsReservedMaxClockWithoutCreatingState() {
        val guard = ReplayGuard()
        assertFalse(guard.checkAndRecord(key, 1L, Long.MAX_VALUE))
        assertNull(guard.highestCounter(key))
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
    }

    @Test
    fun clockRollbackBeyondSkewRejected() {
        val guard = ReplayGuard(maxClockSkewSecs = 60L)
        assertTrue(guard.checkAndRecord(key, 1L, 1_000L))
        assertFalse(guard.checkAndRecord(key, 2L, 1_000L - 61L))
        // A step within the tolerance is fine.
        assertTrue(guard.checkAndRecord(key, 2L, 1_000L - 60L))
    }

    @Test
    fun rejectedMessageDoesNotAdvanceClockWatermark() {
        val guard = ReplayGuard(maxClockSkewSecs = 60L)
        assertTrue(guard.checkAndRecord(key, 1L, 1_000L))
        // Replay at a later (jumped-forward) clock: rejected, and must not move the mark.
        assertFalse(guard.checkAndRecord(key, 1L, 2_000L))
        // Still inside the skew of the last *accepted* message (1_000), not of 2_000.
        assertTrue(guard.checkAndRecord(key, 2L, 1_900L))
    }

    @Test
    fun highestCounterIsPerSenderHighWaterMark() {
        val guard = ReplayGuard()
        assertNull(guard.highestCounter(key))
        assertNull(guard.highestCounter(ByteArray(0)))
        assertTrue(guard.checkAndRecord(key, 5L, 100L))
        assertEquals(5L, guard.highestCounter(key)!!)
        assertNull(guard.highestCounter(otherKey))
        // A late in-window counter is accepted but never lowers the high-water mark.
        assertTrue(guard.checkAndRecord(key, 4L, 100L))
        assertEquals(5L, guard.highestCounter(key.copyOf())!!)
    }

    // ------------------------------------------------------------------ snapshot / restore

    @Test
    fun snapshotRoundTripRestoresReplayAndClockState() {
        val guard = ReplayGuard(windowSize = 8, maxClockSkewSecs = 60L)
        assertTrue(guard.checkAndRecord(key, 5L, 1_000L))
        assertTrue(guard.checkAndRecord(key, 7L, 1_010L))
        assertTrue(guard.checkAndRecord(key, 6L, 1_010L))
        val snapshot = guard.snapshot(macKey)
        assertArrayEquals(snapshot, guard.snapshot(macKey))

        val restored = ReplayGuard(windowSize = 8, maxClockSkewSecs = 60L)
        restored.restore(snapshot, macKey, nowUnix = 1_010L)
        // snapshot -> restore -> snapshot is byte-identical.
        assertArrayEquals(snapshot, restored.snapshot(macKey))
        assertFalse(restored.checkAndRecord(key, 7L, 1_010L)) // replay
        assertFalse(restored.checkAndRecord(key, 6L, 1_010L)) // replay
        assertFalse(restored.checkAndRecord(key, 5L, 1_010L)) // replay
        // Clock watermark survived: 900 is more than 60 s behind the accepted 1_010.
        assertFalse(restored.checkAndRecord(key, 8L, 900L))
        assertTrue(restored.checkAndRecord(key, 8L, 960L))
        // The source guard is untouched by work done on the restored copy.
        assertArrayEquals(snapshot, guard.snapshot(macKey))
    }

    @Test
    fun snapshotIsCanonicalAcrossInsertionOrder() {
        val first = ReplayGuard()
        assertTrue(first.checkAndRecord(key, 1L, 100L))
        assertTrue(first.checkAndRecord(otherKey, 2L, 200L))

        val second = ReplayGuard()
        assertTrue(second.checkAndRecord(otherKey, 2L, 200L))
        assertTrue(second.checkAndRecord(key, 1L, 100L))

        assertArrayEquals(first.snapshot(macKey), second.snapshot(macKey))
    }

    @Test
    fun emptySnapshotRoundTrips() {
        val snapshot = ReplayGuard().snapshot(macKey)
        val restored = ReplayGuard()
        restored.restore(snapshot, macKey, nowUnix = 0L)
        assertArrayEquals(snapshot, restored.snapshot(macKey))
        assertTrue(restored.checkAndRecord(key, 0L, 100L))
    }

    @Test
    fun snapshotContainsOnlyHashedSenderIdentity() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        assertFalse(containsSubsequence(guard.snapshot(macKey), key))
    }

    @Test
    fun snapshotAndRestoreRequireMacKey() {
        assertThrows(IllegalArgumentException::class.java) { ReplayGuard().snapshot(ByteArray(0)) }
        val snapshot = ReplayGuard().snapshot(macKey)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot, ByteArray(0), 100L)
        }
    }

    @Test
    fun restoreRejectsForgedBytesOrWrongMacKey() {
        val snapshot = validSnapshot()
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot, otherMacKey, 100L)
        }
        val forged = snapshot.copyOf().also {
            it[FIRST_SEEN_OFFSET] = (it[FIRST_SEEN_OFFSET].toInt() xor 1).toByte()
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(forged, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsBadChecksumEvenWithValidMac() {
        val payload = payloadOf(validSnapshot())
        val crc = CRC32().apply { update(payload) }.value.toInt()
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(reseal(payload, crcOverride = crc xor 1), macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsBadMagicAndUnsupportedVersion() {
        val badMagic = mutate(validSnapshot()) { it.put(0, 'X'.code.toByte()) }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(badMagic, macKey, 100L)
        }
        val badVersion = mutate(validSnapshot()) { it.put(VERSION_OFFSET, 99.toByte()) }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(badVersion, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsOversizedTruncatedAndTrailingSnapshots() {
        val snapshot = validSnapshot()
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(ByteArray(0), macKey, 100L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot + ByteArray(1_000_000), macKey, 100L)
        }
        // Truncated but correctly MACed: the parser hits EOF mid-entry.
        val payload = payloadOf(snapshot)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(reseal(payload.copyOf(payload.size - 8)), macKey, 100L)
        }
        // Trailing byte after a complete payload is rejected.
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(reseal(payload + byteArrayOf(0)), macKey, 100L)
        }
        // Truncated raw bytes fail the MAC first.
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot.copyOf(snapshot.size - 1), macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsDuplicateFingerprint() {
        val payload = payloadOf(validSnapshot())
        val entry = payload.copyOfRange(FIRST_ENTRY_OFFSET, payload.size)
        val two = payload.copyOf(payload.size + entry.size)
        System.arraycopy(entry, 0, two, payload.size, entry.size)
        ByteBuffer.wrap(two).putInt(SENDER_COUNT_OFFSET, 2)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(reseal(two), macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsSenderCountAboveCapacity() {
        val payload = payloadOf(validSnapshot())
        ByteBuffer.wrap(payload).putInt(SENDER_COUNT_OFFSET, 3)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard(maxSenders = 2).restore(reseal(payload), macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsNegativeClockWatermark() {
        val bad = mutate(validSnapshot()) { it.putLong(FIRST_LAST_NOW_OFFSET, -1L) }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(bad, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsSeenCounterAboveHighest() {
        val bad = mutate(validSnapshot()) { it.putLong(FIRST_SEEN_OFFSET, 11L) }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(bad, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsNegativeSeenCounter() {
        // Window larger than highest makes `floor` negative: without an explicit
        // `counter >= 0` check, -1 passes `counter <= floor || counter > highest`.
        val bad = mutate(guardWith(windowSize = 128).snapshot(macKey)) {
            it.putLong(FIRST_SEEN_OFFSET, -1L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard(windowSize = 128).restore(bad, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsDuplicateSeenCounter() {
        val bad = mutate(validSnapshot()) { it.putLong(FIRST_SEEN_OFFSET + 8, 7L) }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(bad, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsHighestCounterNotRecorded() {
        // Window 8 so that replacing highest (10) with 6 is still inside the window;
        // the failure is then specifically "highest not in seen".
        val bad = mutate(guardWith(windowSize = 8).snapshot(macKey)) {
            it.putLong(FIRST_SEEN_OFFSET + 24, 6L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard(windowSize = 8).restore(bad, macKey, 100L)
        }
    }

    @Test
    fun restoreRejectsStaleAndEmptyCheckpoints() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        val old = guard.snapshot(macKey)
        assertTrue(guard.checkAndRecord(key, 2L, 100L))
        val empty = ReplayGuard().snapshot(macKey)
        assertThrows(IllegalArgumentException::class.java) {
            guard.restore(old, macKey, 100L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            guard.restore(empty, macKey, 100L)
        }
        val negativeGeneration = mutate(guard.snapshot(macKey)) {
            it.putLong(GENERATION_OFFSET, -1L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            guard.restore(negativeGeneration, macKey, 100L)
        }
        // None of the rollback attempts touched the live state.
        assertEquals(2L, guard.highestCounter(key)!!)
    }

    @Test
    fun restoreRejectsClockWatermarkAheadOfNow() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 1_000L))
        val snapshot = guard.snapshot(macKey)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard(maxClockSkewSecs = 60L).restore(snapshot, macKey, nowUnix = 939L)
        }
        val restored = ReplayGuard(maxClockSkewSecs = 60L)
        restored.restore(snapshot, macKey, nowUnix = 940L)
        assertEquals(1L, restored.highestCounter(key)!!)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot, macKey, nowUnix = -1L)
        }
    }

    @Test
    fun restoreRejectsReservedMaxClockWatermark() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 1_000L))
        val bad = mutate(guard.snapshot(macKey)) { it.putLong(FIRST_LAST_NOW_OFFSET, Long.MAX_VALUE) }
        // With nowUnix = MAX-1 and a huge skew the "ahead of now" check would pass,
        // so only the explicit MAX rejection can reject this.
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard(maxClockSkewSecs = Long.MAX_VALUE)
                .restore(bad, macKey, nowUnix = Long.MAX_VALUE - 1)
        }
    }

    @Test
    fun restoreRejectsReservedMaxNowUnix() {
        val snapshot = ReplayGuard().snapshot(macKey)
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot, macKey, nowUnix = Long.MAX_VALUE)
        }
    }

    @Test
    fun restoreIsAllOrNothingOnMidParseFailure() {
        val target = ReplayGuard()
        assertTrue(target.checkAndRecord(key, 3L, 100L))
        val bad = mutate(validSnapshot()) { it.putLong(FIRST_SEEN_OFFSET + 8, 7L) }
        assertThrows(IllegalArgumentException::class.java) {
            target.restore(bad, macKey, 100L)
        }
        assertEquals(3L, target.highestCounter(key)!!)
        assertFalse(target.checkAndRecord(key, 3L, 100L))
        assertTrue(target.checkAndRecord(key, 4L, 100L))
    }

    @Test
    fun restoreAndAcceptAreSerializedWithoutLostUpdate() {
        val pool = Executors.newFixedThreadPool(2)
        try {
            repeat(25) {
                val guard = ReplayGuard()
                assertTrue(guard.checkAndRecord(key, 1L, 100L))
                val snapshot = guard.snapshot(macKey)
                val start = CountDownLatch(1)
                val restoreFuture = pool.submit(Callable {
                    start.await()
                    try {
                        guard.restore(snapshot, macKey, nowUnix = 200L)
                        true
                    } catch (e: IllegalArgumentException) {
                        false // stale: an accept won the race
                    }
                })
                val acceptFuture = pool.submit(Callable {
                    start.await()
                    guard.checkAndRecord(key, 2L, 200L)
                })
                start.countDown()
                restoreFuture.get(10, TimeUnit.SECONDS)
                assertTrue(acceptFuture.get(10, TimeUnit.SECONDS))
                // Whichever operation won, the accepted counter must not be lost.
                assertEquals(2L, guard.highestCounter(key)!!)
                assertFalse(guard.checkAndRecord(key, 2L, 200L))
            }
        } finally {
            pool.shutdownNow()
        }
    }

    // ------------------------------------------------------------------ strict / two-phase / generation

    @Test
    fun strictModeRejectsLateInWindowCounterAtomically() {
        val guard = ReplayGuard(windowSize = 8)
        assertTrue(guard.checkAndRecordStrict(key, 10L, 100L))
        // The window alone would accept the never-seen 7; strict mode does not.
        assertFalse(guard.checkAndRecordStrict(key, 7L, 100L))
        assertTrue(guard.checkAndRecordStrict(key, 11L, 100L))
        // The non-strict API keeps its documented reordering tolerance.
        assertTrue(guard.checkAndRecord(key, 7L, 100L))
    }

    @Test
    fun checkAndRecordThenCommitsOnSuccess() {
        val guard = ReplayGuard()
        var tentativeSnapshot: ByteArray? = null
        val result = guard.checkAndRecordThen(key, 1L, 100L) {
            tentativeSnapshot = guard.snapshot(macKey) // read-only, re-enters the lock
            "ok"
        }
        assertEquals("ok", result)
        assertTrue(tentativeSnapshot != null)
        assertFalse(guard.checkAndRecord(key, 1L, 100L)) // committed
    }

    @Test
    fun checkAndRecordThenRollsBackOnFailure() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 10L, 100L))
        val generationBefore = guard.generation()
        assertThrows(IllegalStateException::class.java) {
            guard.checkAndRecordThen<Unit>(key, 20L, 100L) {
                throw IllegalStateException("ack or persist failed")
            }
        }
        assertEquals(10L, guard.highestCounter(key)!!)
        assertEquals(generationBefore, guard.generation())
        assertTrue(guard.checkAndRecord(key, 20L, 100L)) // can be retried
    }

    @Test
    fun checkAndRecordThenDoesNotRunActionWhenRejected() {
        val guard = ReplayGuard()
        var ran = false
        val result = guard.checkAndRecordThen(key, -1L, 100L) {
            ran = true
            "never"
        }
        assertEquals(null, result)
        assertFalse(ran)
    }

    @Test
    fun restoreAcceptsEqualGenerationAndRejectsOlderMinimum() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        val snapshot = guard.snapshot(macKey)
        val persisted = guard.generation() // caller persists this outside the snapshot

        val equal = ReplayGuard()
        equal.restore(snapshot, macKey, nowUnix = 100L, minGeneration = persisted)
        assertEquals(1L, equal.highestCounter(key)!!)

        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(snapshot, macKey, nowUnix = 100L, minGeneration = persisted + 1)
        }
    }

    @Test
    fun postRestartRollbackRequiresExternallyPersistedGeneration() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        val oldSnapshot = guard.snapshot(macKey)
        assertTrue(guard.checkAndRecord(key, 2L, 100L))
        val persisted = guard.generation()

        // A restarted guard starts at generation 0, so without the external value the
        // oldest authentic snapshot still restores (documented per-process limit).
        val naive = ReplayGuard()
        naive.restore(oldSnapshot, macKey, nowUnix = 100L)
        assertEquals(1L, naive.highestCounter(key)!!)

        // With the externally persisted generation the rollback is rejected.
        assertThrows(IllegalArgumentException::class.java) {
            ReplayGuard().restore(oldSnapshot, macKey, nowUnix = 100L, minGeneration = persisted)
        }
    }

    @Test
    fun forgetSenderFreesCapacityAndAdvancesGeneration() {
        val guard = ReplayGuard(maxSenders = 1)
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        val oldSnapshot = guard.snapshot(macKey)
        assertFalse(guard.checkAndRecord(otherKey, 1L, 100L))
        val before = guard.generation()
        assertTrue(guard.forgetSender(key))
        assertTrue(guard.generation() > before)
        assertTrue(guard.checkAndRecord(otherKey, 1L, 100L))
        assertFalse(guard.forgetSender(key)) // already gone
        assertThrows(IllegalArgumentException::class.java) {
            guard.restore(oldSnapshot, macKey, nowUnix = 100L)
        }
    }

    @Test
    fun resetClearsSendersAndAdvancesGeneration() {
        val guard = ReplayGuard()
        assertTrue(guard.checkAndRecord(key, 1L, 100L))
        val before = guard.generation()
        guard.reset()
        assertTrue(guard.generation() > before)
        assertEquals(null, guard.highestCounter(key))
    }

    // ------------------------------------------------------------------ concurrency

    @Test
    fun concurrentSameCounterAcceptedExactlyOnce() {
        val guard = ReplayGuard()
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val start = CountDownLatch(1)
            val done = CountDownLatch(threads)
            val results = Collections.synchronizedList(ArrayList<Boolean>())
            repeat(threads) {
                pool.execute {
                    start.await()
                    results.add(guard.checkAndRecord(key, 42L, 100L))
                    done.countDown()
                }
            }
            start.countDown()
            assertTrue(done.await(10, TimeUnit.SECONDS))
            assertEquals(1, results.count { it })
        } finally {
            pool.shutdownNow()
        }
    }

    // ------------------------------------------------------------------ helpers

    /** A guard holding one sender at highest 10 with seen `{7,8,9,10}`. */
    private fun guardWith(windowSize: Int = 4): ReplayGuard {
        val guard = ReplayGuard(windowSize = windowSize)
        for (counter in longArrayOf(10L, 9L, 8L, 7L)) {
            assertTrue(guard.checkAndRecord(key, counter, 100L))
        }
        return guard
    }

    private fun validSnapshot(): ByteArray = guardWith().snapshot(macKey)

    private fun payloadOf(snapshot: ByteArray): ByteArray =
        snapshot.copyOf(snapshot.size - TRAILER_LEN)

    /** Recomputes CRC-32 (unless overridden) and HMAC over [payload]. */
    private fun reseal(payload: ByteArray, crcOverride: Int? = null): ByteArray {
        val crc = crcOverride ?: CRC32().apply { update(payload) }.value.toInt()
        val withCrc = payload.copyOf(payload.size + 4)
        ByteBuffer.wrap(withCrc).putInt(payload.size, crc)
        val mac = Mac.getInstance("HmacSHA256")
            .apply { init(SecretKeySpec(macKey, "HmacSHA256")) }
            .doFinal(withCrc)
        return withCrc + mac
    }

    /** Mutates the payload of a valid snapshot, then restores valid CRC and MAC. */
    private fun mutate(snapshot: ByteArray, block: (ByteBuffer) -> Unit): ByteArray {
        val payload = payloadOf(snapshot)
        block(ByteBuffer.wrap(payload))
        return reseal(payload)
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        for (start in 0..haystack.size - needle.size) {
            var match = true
            for (i in needle.indices) {
                if (haystack[start + i] != needle[i]) {
                    match = false
                    break
                }
            }
            if (match) return true
        }
        return false
    }

    private companion object {
        /** magic (4) + version (1) + generation (8) + sender count (4). */
        const val FIRST_ENTRY_OFFSET = 4 + 1 + 8 + 4
        const val VERSION_OFFSET = 4
        const val GENERATION_OFFSET = 5
        const val SENDER_COUNT_OFFSET = 13
        const val FIRST_LAST_NOW_OFFSET = FIRST_ENTRY_OFFSET + 32 + 8
        const val FIRST_SEEN_OFFSET = FIRST_LAST_NOW_OFFSET + 8 + 4
        const val TRAILER_LEN = 4 + 32
    }
}
