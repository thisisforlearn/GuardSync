package com.guardsync.transport

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * In-memory anti-replay guard for courier envelopes: one bounded counter window per
 * sender, bounded in both window size and sender count.
 *
 * # Exact contract of [checkAndRecord]
 * Returns `true` iff the counter was accepted **and recorded**; returns `false` iff it
 * was rejected and **nothing** was recorded. It never throws for attacker-controlled
 * input. Rejection reasons (deliberately not distinguished, to give no oracle):
 *  - `senderKey` is empty, or `counter < 0`, or `counter == Long.MAX_VALUE`, or
 *    `nowUnix < 0`, or `nowUnix == Long.MAX_VALUE`;
 *  - replay: the counter is already marked seen for this sender;
 *  - too old: `counter <= highest - windowSize` for this sender;
 *  - clock rollback: `nowUnix < lastAcceptedNow - maxClockSkewSecs` for this sender;
 *  - capacity: a **new** sender arrives while [maxSenders] entries are already held.
 *
 * `Long.MAX_VALUE` is reserved for both counters and clocks (mirrors Rust `u64::MAX`
 * for counters): accepting a MAX counter would make `highest` unreachable by any later
 * counter and permanently kill that sender stream, and a MAX clock watermark would
 * reject every real timestamp.
 *
 * # Window semantics (explicit trade-off)
 * The first accepted counter becomes `highest`. A counter `c > highest` is accepted and
 * advances the window, forgetting every seen value `<= c - windowSize`. A counter
 * `c <= highest` is accepted once iff `highest - windowSize < c`; a second submission
 * of the same value is rejected. This deliberately tolerates out-of-order delivery: a
 * **late, never-seen** counter below `highest` is accepted. That is weaker than strict
 * monotonicity (which would reject everything `<= highest`), but it is the point of the
 * window: messages reordered by the courier still get through. [highestCounter] exposes
 * the per-sender high-water mark; callers whose protocol guarantees ordering should use
 * [checkAndRecordStrict], which enforces `counter > highest` atomically inside the lock.
 *
 * # Bounds and state
 * Each sender holds at most [windowSize] seen counters, and at most [maxSenders]
 * senders are tracked, so memory is bounded. [senderKey] is **never stored**: only its
 * SHA-256 fingerprint is kept, so the guard cannot leak the key it was given. Entries
 * are never evicted automatically (a new sender is rejected when full) because
 * dropping state would silently re-arm replays; size [maxSenders] for the expected
 * peer count. To rotate a retired sender call [forgetSender], or [reset] everything;
 * both advance the generation. All live state is per-process and lost on restart -
 * see [snapshot]/[restore].
 *
 * # Persistence is the caller's responsibility
 * [snapshot] serializes the full state (per-sender high-water mark, clock watermark and
 * seen set) and [restore] loads it back after a process restart. Only the **keyed** API
 * exists: the snapshot carries a CRC-32 for accidental corruption and an
 * HMAC-SHA-256 tag over the payload, and [restore] also checks a monotonic generation
 * stamp so an older checkpoint cannot roll state back. An unkeyed restore would let
 * anyone who can write the checkpoint re-arm replays, so it is deliberately not
 * provided. The HMAC key is caller-owned, is not retained by the guard, and should be a
 * high-entropy secret kept separately from the snapshot (e.g. in the Android Keystore).
 *
 * The generation is itself only in memory plus the snapshot: after a process restart a
 * fresh guard starts at 0, so the oldest authentic snapshot would otherwise pass.
 * Callers must persist [generation] **outside** the snapshot and pass it as
 * `minGeneration` to [restore]. That external value is the only rollback protection
 * across restarts; the snapshot's own generation protects one process lifetime.
 *
 * Guard state must be persisted **after** the envelope was acked, never before. If a
 * snapshot containing a counter is written and the app crashes before the ack, the
 * redelivered envelope can never be opened again (its counter is already recorded).
 * For a transactional update use [checkAndRecordThen]: the counter is tentatively
 * recorded, the caller's ack+persist action runs, and a thrown exception rolls the
 * guard back.
 *
 * The snapshot contains only SHA-256 sender fingerprints, never sender key bytes;
 * those fingerprints are stable pseudonymous identifiers (they link traffic from the
 * same sender) and, for a low-entropy sender key, could be brute-forced. Store
 * snapshots in private app storage and treat them as sensitive metadata. Nothing is
 * persisted automatically.
 *
 * # Thread safety
 * Every method is safe to call from any thread; state is guarded by one private lock.
 * [restore] is all-or-nothing and runs entirely under the lock, so it cannot lose a
 * concurrent accepted message: either it applies before the accept or its generation
 * is already stale and it is rejected.
 *
 * # Clock-skew bound
 * This guard detects the local clock moving *backwards* between **accepted** messages
 * from the same sender: the watermark only advances when a message is accepted, never
 * on a rejected one, and it is never lowered. It does not validate absolute time -
 * [Envelope.open] does that against the sealed `createdUnix`.
 *
 * Because the watermark is monotonic, one accepted message at a far-future `nowUnix`
 * (bad clock jump) makes later, corrected traffic fail until the clock is within
 * [maxClockSkewSecs] again. To re-anchor, fix the clock and either wait for it to catch
 * up, discard the guard, or restore a checkpoint taken before the jump into a fresh
 * guard ([restore] validates the watermark against the caller's `nowUnix`).
 */
class ReplayGuard(
    /** Maximum number of distinct senders tracked before new senders are rejected. */
    private val maxSenders: Int = DEFAULT_MAX_SENDERS,
    /** Number of counters remembered below the highest seen counter, per sender. */
    private val windowSize: Int = DEFAULT_WINDOW_SIZE,
    /** How far the local clock may step backwards without rejecting a sender's traffic. */
    private val maxClockSkewSecs: Long = DEFAULT_MAX_CLOCK_SKEW_SECS,
) {

    init {
        require(maxSenders > 0) { "maxSenders must be positive" }
        require(windowSize > 0) { "windowSize must be positive" }
        require(maxClockSkewSecs >= 0L) { "maxClockSkewSecs must be non-negative" }
    }

    /** Per-sender anti-replay window; [seen] never exceeds [windowSize] entries. */
    private class SenderState(var highest: Long, var lastNowUnix: Long) {
        val seen = HashSet<Long>()
    }

    /** SHA-256 fingerprint of a sender key; raw key material is never retained. */
    private class Fingerprint(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is Fingerprint && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    private val lock = Any()
    private val senders = HashMap<Fingerprint, SenderState>()

    /**
     * Monotonic state version, advanced on every accepted message. A snapshot carries
     * it so restoring an older checkpoint is rejected. Guarded by [lock].
     */
    private var generation = 0L

    /**
     * Check [counter] for [senderKey] and, if acceptable, record it. See the class
     * documentation for the exact accept/reject rules. Thread-safe; never throws for
     * bad input.
     */
    fun checkAndRecord(senderKey: ByteArray, counter: Long, nowUnix: Long): Boolean =
        check(senderKey, counter, nowUnix, strict = false)

    /**
     * Strict-monotonic variant of [checkAndRecord]: inside the same lock it also
     * rejects any counter `<= highestCounter(senderKey)` (the first counter for a
     * sender is accepted). Prefer this over an external
     * `counter <= highestCounter(key)` check, which is not atomic with recording.
     */
    fun checkAndRecordStrict(senderKey: ByteArray, counter: Long, nowUnix: Long): Boolean =
        check(senderKey, counter, nowUnix, strict = true)

    /**
     * Two-phase [checkAndRecord] for callers that persist the guard only **after** the
     * envelope was acked: [action] runs while the counter is tentatively recorded. If
     * it returns normally the record is committed; if it throws, the guard state
     * (sender window, clock watermark and generation) is rolled back and the exception
     * is rethrown.
     *
     * [action] runs while the guard lock is held: it must be short and must not call
     * mutating guard methods (read-only calls such as [snapshot] or [generation] are
     * fine). Returns `null` without running [action] when the counter would be
     * rejected.
     */
    fun <T> checkAndRecordThen(
        senderKey: ByteArray,
        counter: Long,
        nowUnix: Long,
        action: () -> T,
    ): T? {
        if (!validInput(senderKey, counter, nowUnix)) return null
        val id = fingerprint(senderKey)
        synchronized(lock) {
            val existing = senders[id]
            val backup = existing?.let { state ->
                SenderState(state.highest, state.lastNowUnix).also { it.seen.addAll(state.seen) }
            }
            val previousGeneration = generation
            if (!recordLocked(id, counter, nowUnix, strict = false)) return null
            return try {
                action()
            } catch (t: Throwable) {
                if (existing == null) {
                    senders.remove(id)
                } else {
                    existing.highest = backup!!.highest
                    existing.lastNowUnix = backup.lastNowUnix
                    existing.seen.clear()
                    existing.seen.addAll(backup.seen)
                }
                generation = previousGeneration
                throw t
            }
        }
    }

    private fun check(senderKey: ByteArray, counter: Long, nowUnix: Long, strict: Boolean): Boolean {
        if (!validInput(senderKey, counter, nowUnix)) return false
        val id = fingerprint(senderKey)
        synchronized(lock) {
            return recordLocked(id, counter, nowUnix, strict)
        }
    }

    private fun validInput(senderKey: ByteArray, counter: Long, nowUnix: Long): Boolean =
        senderKey.isNotEmpty() && counter >= 0L && counter != Long.MAX_VALUE &&
            nowUnix >= 0L && nowUnix != Long.MAX_VALUE

    private fun fingerprint(senderKey: ByteArray): Fingerprint =
        Fingerprint(MessageDigest.getInstance("SHA-256").digest(senderKey))

    /** Acceptance + recording; the caller holds [lock]. Returns false without mutating. */
    private fun recordLocked(id: Fingerprint, counter: Long, nowUnix: Long, strict: Boolean): Boolean {
        val state = senders[id]
        if (state == null) {
            if (senders.size >= maxSenders) return false
            val fresh = SenderState(highest = counter, lastNowUnix = nowUnix)
            fresh.seen.add(counter)
            senders[id] = fresh
            advanceGeneration()
            return true
        }

        // Local clock must not have moved backwards beyond the allowed skew.
        if (nowUnix < saturatingSubtract(state.lastNowUnix, maxClockSkewSecs)) return false

        // Strict mode: the high-water check happens inside this same lock.
        if (strict && counter <= state.highest) return false

        if (counter > state.highest) {
            val floor = saturatingSubtract(counter, windowSize.toLong())
            state.seen.removeAll { it <= floor }
            state.seen.add(counter)
            state.highest = counter
        } else {
            val floor = saturatingSubtract(state.highest, windowSize.toLong())
            if (counter <= floor) return false
            if (!state.seen.add(counter)) return false
        }

        // Only an accepted message may advance the clock watermark. It is never
        // lowered: a within-skew backwards step must not let the clock creep down.
        if (nowUnix > state.lastNowUnix) state.lastNowUnix = nowUnix
        advanceGeneration()
        return true
    }

    /**
     * Highest accepted counter for [senderKey], or `null` if the sender is unknown (or
     * the key is empty). This is the per-sender high-water mark; it never decreases,
     * even when a late counter inside the window is accepted. Thread-safe.
     *
     * A caller-side check `counter <= highestCounter(key)` is **not** atomic with
     * [checkAndRecord]; use [checkAndRecordStrict] when strict ordering is required.
     */
    fun highestCounter(senderKey: ByteArray): Long? {
        if (senderKey.isEmpty()) return null
        val id = fingerprint(senderKey)
        return synchronized(lock) { senders[id]?.highest }
    }

    /**
     * Current monotonic state version. Persist this **outside** the snapshot (e.g. in
     * private storage next to the acked envelope state) and pass it as
     * `minGeneration` to [restore]; otherwise an old authentic snapshot can be
     * restored after a process restart. Thread-safe.
     */
    fun generation(): Long = synchronized(lock) { generation }

    /**
     * Remove [senderKey]'s state, freeing a sender slot. Returns true if it existed.
     *
     * Only use this when that sender stream is permanently retired or rotated: it
     * re-arms replay protection for the sender's old counters. The generation advances
     * so an older snapshot cannot resurrect the entry.
     */
    fun forgetSender(senderKey: ByteArray): Boolean {
        if (senderKey.isEmpty()) return false
        val id = fingerprint(senderKey)
        synchronized(lock) {
            if (senders.remove(id) == null) return false
            advanceGeneration()
            return true
        }
    }

    /**
     * Drop all sender state (full rotation/reset). The generation advances so older
     * snapshots are stale.
     */
    fun reset() {
        synchronized(lock) {
            senders.clear()
            advanceGeneration()
        }
    }

    // -----------------------------------------------------------------------
    // Persistence
    // -----------------------------------------------------------------------

    /**
     * Serialize the current replay state for persistence across process restarts.
     *
     * The output is `payload || CRC-32(payload) || HMAC-SHA-256(macKey, payload || CRC)`,
     * where the payload is the magic `GSRG`, format version, the monotonic generation,
     * and each sender (sorted by fingerprint) with its highest accepted counter, clock
     * watermark, and sorted seen counters. It is deterministic: equal state and
     * generation produce equal bytes.
     *
     * @param macKey non-empty caller-owned HMAC key; not retained or modified. Use a
     *   high-entropy key stored separately from the snapshot.
     */
    fun snapshot(macKey: ByteArray): ByteArray {
        require(macKey.isNotEmpty()) { "macKey must not be empty" }
        return synchronized(lock) {
            val payload = ByteArrayOutputStream()
            DataOutputStream(payload).use { data ->
                data.write(SNAPSHOT_MAGIC)
                data.writeByte(SNAPSHOT_VERSION)
                data.writeLong(generation)
                data.writeInt(senders.size)
                val ordered = senders.entries.sortedWith(
                    Comparator { a, b -> compareUnsigned(a.key.bytes, b.key.bytes) },
                )
                for ((id, state) in ordered) {
                    data.write(id.bytes)
                    data.writeLong(state.highest)
                    data.writeLong(state.lastNowUnix)
                    val seen = state.seen.sorted()
                    data.writeInt(seen.size)
                    for (counter in seen) data.writeLong(counter)
                }
            }
            val payloadBytes = payload.toByteArray()
            val crc = CRC32().apply { update(payloadBytes) }.value.toInt()
            val withCrc = payloadBytes + ByteBuffer.allocate(4).putInt(crc).array()
            withCrc + hmac(macKey, withCrc)
        }
    }

    /**
     * Replace this guard's state with a snapshot produced by [snapshot].
     *
     * Verifies the HMAC-SHA-256 tag, then the CRC-32, then parses and validates: format
     * version, generation (must not be older than this guard's), sender and window
     * bounds, counter ranges (`0 <= counter < Long.MAX_VALUE`), unique fingerprints and
     * seen counters, window membership, `highest` being marked seen, and the clock
     * watermark. Throws [IllegalArgumentException] on any problem and leaves the
     * current state untouched (all-or-nothing). The whole operation runs under the
     * guard lock.
     *
     * @param bytes snapshot produced by [snapshot].
     * @param macKey the same caller-owned HMAC key used to create [bytes]; not retained.
     * @param nowUnix current unix seconds, `0 <= nowUnix < Long.MAX_VALUE`. The restored
     *   clock watermark may not exceed `nowUnix + maxClockSkewSecs` (saturating), so a
     *   checkpoint cannot lock a sender out with a far-future watermark.
     * @param minGeneration highest generation the caller has durably persisted outside
     *   the snapshot (see [generation]), or `0` if none. The snapshot generation must be
     *   `>= minGeneration`; equality is accepted. Without this, a fresh process (whose
     *   in-memory generation is 0) would accept the oldest authentic snapshot.
     */
    fun restore(bytes: ByteArray, macKey: ByteArray, nowUnix: Long, minGeneration: Long = 0L) {
        require(macKey.isNotEmpty()) { "macKey must not be empty" }
        require(nowUnix >= 0L && nowUnix != Long.MAX_VALUE) {
            "nowUnix must be in [0, Long.MAX_VALUE)"
        }
        require(minGeneration >= 0L) { "minGeneration must be non-negative" }
        synchronized(lock) {
            if (bytes.size.toLong() < MIN_SNAPSHOT_BYTES ||
                bytes.size.toLong() > maxSnapshotBytes()
            ) {
                throw IllegalArgumentException("invalid replay snapshot size")
            }

            // Integrity first: never parse attacker-controlled bytes before the MAC.
            val bodyLen = bytes.size - MAC_LEN
            val expectedMac = hmac(macKey, bytes.copyOfRange(0, bodyLen))
            if (!MessageDigest.isEqual(expectedMac, bytes.copyOfRange(bodyLen, bytes.size))) {
                throw IllegalArgumentException("replay snapshot integrity check failed")
            }
            val payloadLen = bodyLen - CRC_LEN
            val payload = bytes.copyOfRange(0, payloadLen)
            val storedCrc = ByteBuffer.wrap(bytes, payloadLen, CRC_LEN).int
            val actualCrc = CRC32().apply { update(payload) }.value.toInt()
            if (storedCrc != actualCrc) {
                throw IllegalArgumentException("replay snapshot checksum mismatch")
            }

            val parsed = HashMap<Fingerprint, SenderState>()
            var snapshotGeneration: Long
            try {
                DataInputStream(ByteArrayInputStream(payload)).use { data ->
                    val magic = ByteArray(SNAPSHOT_MAGIC.size)
                    data.readFully(magic)
                    if (!magic.contentEquals(SNAPSHOT_MAGIC)) {
                        throw IllegalArgumentException("invalid replay snapshot magic")
                    }
                    if (data.readUnsignedByte() != SNAPSHOT_VERSION) {
                        throw IllegalArgumentException("unsupported replay snapshot version")
                    }
                    snapshotGeneration = data.readLong()
                    if (snapshotGeneration < 0L) {
                        throw IllegalArgumentException("invalid replay snapshot generation")
                    }
                    if (snapshotGeneration < generation) {
                        throw IllegalArgumentException("stale replay snapshot")
                    }
                    if (snapshotGeneration < minGeneration) {
                        throw IllegalArgumentException("replay snapshot older than persisted generation")
                    }
                    val senderCount = data.readInt()
                    if (senderCount < 0 || senderCount > maxSenders) {
                        throw IllegalArgumentException("invalid sender count")
                    }
                    repeat(senderCount) {
                        val fingerprint = ByteArray(FINGERPRINT_LEN)
                        data.readFully(fingerprint)
                        val id = Fingerprint(fingerprint)
                        if (parsed.containsKey(id)) {
                            throw IllegalArgumentException("duplicate sender fingerprint")
                        }
                        val highest = data.readLong()
                        if (highest < 0L || highest == Long.MAX_VALUE) {
                            throw IllegalArgumentException("invalid highest counter")
                        }
                        val lastNowUnix = data.readLong()
                        if (lastNowUnix < 0L || lastNowUnix == Long.MAX_VALUE) {
                            throw IllegalArgumentException("invalid clock watermark")
                        }
                        if (lastNowUnix > saturatedAdd(nowUnix, maxClockSkewSecs)) {
                            throw IllegalArgumentException("clock watermark is ahead of nowUnix")
                        }
                        val seenCount = data.readInt()
                        if (seenCount < 1 || seenCount > windowSize) {
                            throw IllegalArgumentException("invalid seen count")
                        }
                        val state = SenderState(highest, lastNowUnix)
                        val floor = saturatingSubtract(highest, windowSize.toLong())
                        repeat(seenCount) {
                            val counter = data.readLong()
                            if (counter < 0L || counter <= floor || counter > highest) {
                                throw IllegalArgumentException("seen counter outside window")
                            }
                            if (!state.seen.add(counter)) {
                                throw IllegalArgumentException("duplicate seen counter")
                            }
                        }
                        // The highest counter must itself be marked seen, otherwise a
                        // replay of it would be accepted after restore.
                        if (highest !in state.seen) {
                            throw IllegalArgumentException("highest counter not recorded")
                        }
                        parsed[id] = state
                    }
                    if (data.read() != -1) {
                        throw IllegalArgumentException("trailing bytes in replay snapshot")
                    }
                }
            } catch (e: EOFException) {
                throw IllegalArgumentException("truncated replay snapshot")
            }
            senders.clear()
            senders.putAll(parsed)
            generation = snapshotGeneration
        }
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    /** Advances the state version; saturates at [Long.MAX_VALUE] (practically unreachable). */
    private fun advanceGeneration() {
        if (generation != Long.MAX_VALUE) generation++
    }

    /** Upper bound for a snapshot under this guard's configuration. */
    private fun maxSnapshotBytes(): Long {
        val seenBytes = saturatedMultiply(windowSize.toLong(), 8L)
        val perSender = saturatedAdd(FINGERPRINT_LEN + 8L + 8L + 4L, seenBytes)
        return saturatedAdd(MIN_SNAPSHOT_BYTES, saturatedMultiply(maxSenders.toLong(), perSender))
    }

    private fun hmac(macKey: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(SecretKeySpec(macKey, HMAC_ALGORITHM))
        return mac.doFinal(data)
    }

    companion object {
        /** Default number of senders tracked. */
        const val DEFAULT_MAX_SENDERS = 64

        /** Default anti-replay window, in counters. */
        const val DEFAULT_WINDOW_SIZE = 128

        /** Default tolerated backwards clock step, 5 minutes. */
        const val DEFAULT_MAX_CLOCK_SKEW_SECS = 300L

        private val SNAPSHOT_MAGIC = "GSRG".toByteArray(Charsets.US_ASCII)
        private const val SNAPSHOT_VERSION = 2
        private const val FINGERPRINT_LEN = 32
        private const val CRC_LEN = 4
        private const val MAC_LEN = 32
        private const val HMAC_ALGORITHM = "HmacSHA256"

        /** magic (4) + version (1) + generation (8) + sender count (4) + CRC (4) + MAC (32). */
        private const val MIN_SNAPSHOT_BYTES = 4L + 1L + 8L + 4L + CRC_LEN + MAC_LEN

        /** [b] must be non-negative; saturates at [Long.MIN_VALUE]. */
        private fun saturatingSubtract(a: Long, b: Long): Long =
            if (a < Long.MIN_VALUE + b) Long.MIN_VALUE else a - b

        /** Non-negative inputs; saturates at [Long.MAX_VALUE]. */
        private fun saturatedAdd(a: Long, b: Long): Long =
            if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b

        /** Non-negative inputs; saturates at [Long.MAX_VALUE]. */
        private fun saturatedMultiply(a: Long, b: Long): Long = when {
            a == 0L || b == 0L -> 0L
            a > Long.MAX_VALUE / b -> Long.MAX_VALUE
            else -> a * b
        }

        /** Unsigned lexicographic order, used only to make snapshots deterministic. */
        private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
            val common = minOf(a.size, b.size)
            for (i in 0 until common) {
                val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (diff != 0) return diff
            }
            return a.size - b.size
        }
    }
}
