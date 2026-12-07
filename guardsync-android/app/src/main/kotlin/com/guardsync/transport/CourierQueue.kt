package com.guardsync.transport

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.SecureRandom

/**
 * Durable disk queue of **sealed** courier envelopes inside a directory shared by
 * Syncthing.
 *
 * # What it stores
 * Only opaque bytes handed to [enqueue]. The queue has no key and never inspects or
 * creates plaintext: callers seal with [Envelope] first, and [SyncthingCourier.stage]
 * additionally refuses bytes that do not look like a GuardSync envelope. File names
 * are random 128-bit hex values with a fixed suffix, so neither content nor sender is
 * revealed by the name.
 *
 * # Atomicity and delivery
 * [enqueue] writes a hidden temp file in the same directory, forces it to disk with
 * `FileDescriptor.sync()`, then renames it to its final name. A reader therefore sees
 * either nothing or a complete file, never a partial envelope. The directory entry
 * itself is not fsynced: the API-24-safe `java.io` surface cannot open a directory for
 * sync, so a sudden power loss may lose the *rename* (the envelope then simply never
 * appears) - it cannot expose a torn envelope.
 *
 * Consumption is two-phase: [beginConsume] first renames a live entry to a unique
 * processing name, then reads it with a hard size bound. The bytes are deleted only
 * when the caller [PendingEnvelope.ack]s them (after handling them durably);
 * [PendingEnvelope.release] puts an unhandled entry back. A crash before ack leaves the
 * processing entry, which [recoverProcessing] (also run by [list]) renames back into
 * the live queue after a grace period. Delivery is therefore **at-least-once** (not
 * exactly-once): a crash can redeliver an envelope, but an unacked envelope is never
 * silently dropped. An ack delete is not fsynced, so a power loss right after ack can
 * also redeliver - again at-least-once, never a loss.
 *
 * # Bounds and safety
 *  - [maxFileBytes] bounds both writes and reads (checked before and during the read).
 *  - [list] only returns direct children whose names match the queue's own random
 *    pattern and whose canonical parent is the canonical root.
 *  - [beginConsume] re-validates the path: a name with separators, a `..` path, or a
 *    symlink whose target resolves outside the root is rejected with
 *    [CourierQueueException.PathRejected] and is not read, renamed or deleted.
 *  - The root directory is trusted configuration; entries in it are untrusted.
 *    Containment uses canonical paths, which defeats `..` and symlink escapes at the
 *    moment of the check; a local attacker racing the check could still swap a
 *    directory entry afterwards (TOCTOU), which is accepted and documented here.
 *
 * # Threading
 * Safe to use from multiple threads. Concurrent [enqueue] calls cannot collide
 * (random names are retried on the astronomically unlikely clash). [beginConsume] of
 * the same file from two threads is serialized by the atomic rename: exactly one wins,
 * the other sees a rejected path. A [PendingEnvelope] handle must be acked/released by
 * one thread; the methods are synchronized and idempotent (second call returns false).
 */
class CourierQueue(
    /** Directory shared with Syncthing. Created on first [enqueue] if missing. */
    val root: File,
    /** Maximum accepted file size in bytes, for writes and reads. */
    private val maxFileBytes: Int = DEFAULT_MAX_FILE_BYTES,
) {

    init {
        require(maxFileBytes > 0) { "maxFileBytes must be positive" }
    }

    // -----------------------------------------------------------------------
    // Enqueue
    // -----------------------------------------------------------------------

    /**
     * Persist [bytes] atomically and return the new file. Rejects empty or oversized
     * input before touching the disk.
     *
     * @throws CourierQueueException.TooLarge if [bytes] is empty or larger than [maxFileBytes].
     * @throws CourierQueueException.Io if the root cannot be created or the write/fsync/rename fails.
     */
    fun enqueue(bytes: ByteArray): File {
        if (bytes.isEmpty() || bytes.size > maxFileBytes) throw CourierQueueException.TooLarge()
        val rootCanonical = ensureRoot()
        val target = uniqueFile { File(rootCanonical, randomHex() + FILE_SUFFIX) }
        val temp = uniqueFile { File(rootCanonical, TEMP_PREFIX + randomHex()) }
        try {
            FileOutputStream(temp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            if (!temp.renameTo(target)) throw IOException("rename failed")
            return target
        } catch (e: Exception) {
            temp.delete()
            throw CourierQueueException.Io()
        }
    }

    // -----------------------------------------------------------------------
    // List / two-phase consume / prune
    // -----------------------------------------------------------------------

    /**
     * Queued envelopes, oldest first ("newest last"), ordered by modification time
     * with the file name as tie-breaker. Returns an empty list when the root is
     * missing or unreadable; never creates anything and never follows an entry out of
     * the root.
     *
     * Each file's timestamp is read exactly once and cached before sorting, so this
     * performs O(n) filesystem stats instead of O(n log n). Stale processing entries
     * are recovered first (see [recoverProcessing]).
     */
    fun list(): List<File> {
        recoverProcessing()
        val rootCanonical = canonicalRootOrNull() ?: return emptyList()
        if (!rootCanonical.isDirectory) return emptyList()
        val children = rootCanonical.listFiles() ?: return emptyList()
        val entries = ArrayList<Pair<File, Long>>(children.size)
        for (child in children) {
            if (!isQueuedEntry(child, rootCanonical)) continue
            entries.add(child to child.lastModified())
        }
        entries.sortWith(compareBy({ it.second }, { it.first.name }))
        return entries.map { it.first }
    }

    /**
     * Number of queued envelopes, without the sort [list] performs. Same filtering
     * rules as [list]; intended for status displays.
     */
    fun count(): Int {
        val rootCanonical = canonicalRootOrNull() ?: return 0
        if (!rootCanonical.isDirectory) return 0
        val children = rootCanonical.listFiles() ?: return 0
        var n = 0
        for (child in children) {
            if (isQueuedEntry(child, rootCanonical)) n++
        }
        return n
    }

    /**
     * Two-phase consume: atomically rename [file] out of the live queue into a unique
     * processing name, then read it (bounded by [maxFileBytes]).
     *
     * The returned [PendingEnvelope] owns the processing file: call
     * [PendingEnvelope.ack] only after the bytes have been durably handled, or
     * [PendingEnvelope.release] to retry later. A crash without either leaves the
     * processing file, which [recoverProcessing] (also run by [list]) puts back after
     * [PROCESSING_STALE_MILLIS].
     *
     * @throws CourierQueueException.PathRejected if [file] is not a live managed direct child.
     * @throws CourierQueueException.Malformed if the processing file is empty.
     * @throws CourierQueueException.TooLarge if it exceeds [maxFileBytes].
     * @throws CourierQueueException.Io if renaming/reading fails; the file is put back when possible.
     */
    fun beginConsume(file: File): PendingEnvelope {
        val rootCanonical = canonicalRootOrNull() ?: throw CourierQueueException.Io()
        if (!isManagedName(file.name)) throw CourierQueueException.PathRejected()
        if (!isDirectChildOf(file, rootCanonical)) throw CourierQueueException.PathRejected()
        if (!file.isFile) throw CourierQueueException.PathRejected()
        val processing = uniqueFile {
            File(rootCanonical, file.name + PROCESSING_INFIX + hex16(System.currentTimeMillis()) + "-" + randomHex())
        }
        if (!file.renameTo(processing)) throw CourierQueueException.Io()
        // Ownership proof: after a real move the source is gone and the processing file exists.
        // A provider that reports success without moving would otherwise let two callers claim
        // the same envelope; treat that as a lost race, never as a second winner.
        if (file.exists() || !processing.isFile) {
            if (processing.isFile) processing.delete()
            throw CourierQueueException.Io()
        }
        return try {
            PendingEnvelope(file, processing, readProcessing(processing))
        } catch (e: Exception) {
            requeueProcessing(processing, file)
            throw e
        }
    }

    /**
     * Handle for an envelope taken out of the live queue by [beginConsume].
     *
     * The processing file stays on disk until exactly one of [ack] or [release]
     * succeeds; both are synchronized and idempotent (a second call returns false).
     * Dropping the handle without either behaves like a crash: recovery redelivers it
     * after the grace period (at-least-once).
     */
    inner class PendingEnvelope internal constructor(
        /** Live-queue file this envelope came from. */
        val source: File,
        /** Unique processing file currently holding the bytes. */
        val processingFile: File,
        /** The envelope bytes; the caller owns them. */
        val bytes: ByteArray,
    ) {
        private var finished = false

        /** Delete the processing file. Call only after [bytes] were durably handled. */
        @Synchronized
        fun ack(): Boolean {
            if (finished) return false
            val deleted = processingFile.delete()
            if (deleted) finished = true
            return deleted
        }

        /** Put the envelope back in the live queue for a later retry. */
        @Synchronized
        fun release(): Boolean {
            if (finished) return false
            val released = requeueProcessing(processingFile, source)
            if (released) finished = true
            return released
        }
    }

    /**
     * Recover processing entries left by a crash (or a caller that never acked):
     * entries whose timestamp is older than [olderThanMillis] are renamed back into
     * the live queue (under a fresh managed name if the original name is taken).
     * [list] calls this with [PROCESSING_STALE_MILLIS]; call with `0` on startup to
     * recover everything immediately.
     *
     * @return number of entries recovered.
     */
    fun recoverProcessing(
        olderThanMillis: Long = PROCESSING_STALE_MILLIS,
        nowMillis: Long = System.currentTimeMillis(),
    ): Int {
        require(olderThanMillis >= 0L) { "olderThanMillis must be non-negative" }
        require(nowMillis >= 0L) { "nowMillis must be non-negative" }
        val rootCanonical = canonicalRootOrNull() ?: return 0
        if (!rootCanonical.isDirectory) return 0
        val children = rootCanonical.listFiles() ?: return 0
        var recovered = 0
        for (child in children) {
            val match = PROCESSING_NAME.matchEntire(child.name) ?: continue
            val originalName = match.groupValues[1]
            if (!isDirectChildOf(child, rootCanonical)) continue
            if (!child.isFile) continue
            // The creation time is in the name: rename preserves mtime, so the file's
            // own timestamp cannot tell a fresh claim of an old envelope from a stale one.
            val createdMillis = match.groupValues[2].toLongOrNull(16) ?: 0L
            // Bounded clock skew (name slightly in the future) is fresh; malformed or
            // far-future names are treated as stale, never as immortal.
            val ageMillis = when {
                createdMillis <= 0L -> Long.MAX_VALUE
                createdMillis <= nowMillis -> nowMillis - createdMillis
                createdMillis - nowMillis <= PROCESSING_FUTURE_TOLERANCE_MILLIS -> 0L
                else -> Long.MAX_VALUE
            }
            if (ageMillis < olderThanMillis) continue
            if (requeueProcessing(child, File(rootCanonical, originalName))) recovered++
        }
        return recovered
    }

    /**
     * Move an unreadable managed entry out of the live queue by renaming it to
     * `<name>.dead` (or `<name>.dead-<random>` if that exists: an existing dead copy is
     * never overwritten). Dead entries are ignored by [list] and [count], are never
     * retried, and are removed by [prune] once old. The data is kept (not deleted), so
     * a false positive stays recoverable.
     *
     * @return true iff [file] was a live managed entry and the rename succeeded.
     */
    fun deadLetter(file: File): Boolean {
        val rootCanonical = canonicalRootOrNull() ?: return false
        if (!isManagedName(file.name)) return false
        if (!isDirectChildOf(file, rootCanonical)) return false
        if (!file.isFile) return false
        return try {
            file.renameTo(uniqueDeadTarget(rootCanonical, file.name))
        } catch (e: SecurityException) {
            false
        } catch (e: CourierQueueException) {
            false
        }
    }

    /**
     * Delete managed, dead-lettered, genuinely abandoned temp files and Syncthing
     * conflict copies of those last modified at or before `nowUnix - maxAgeSecs`.
     * Returns the number of files actually deleted; failed deletions and files with an
     * unknown (`<= 0`) timestamp are left in place.
     *
     * Temp files must match the exact name [enqueue] generates and are additionally
     * protected by [TEMP_GRACE_MILLIS], so a concurrent in-flight enqueue (or a
     * foreign `.tmp-*` file) is never deleted. Conflict copies are pruned only when
     * their base name is one of this queue's own patterns; conflict copies of foreign
     * files are left alone. Processing entries are never pruned:
     * [recoverProcessing]/[list] recover them instead. Never deletes anything outside
     * the root or with a foreign name.
     */
    fun prune(maxAgeSecs: Long, nowUnix: Long): Int {
        require(maxAgeSecs >= 0L) { "maxAgeSecs must be non-negative" }
        val rootCanonical = canonicalRootOrNull() ?: return 0
        val children = rootCanonical.listFiles() ?: return 0
        val cutoffMillis = toMillisSaturating(saturatingSubtract(nowUnix, maxAgeSecs))
        // Extra grace for temp files, which may be actively written by enqueue right now.
        val tempCutoffMillis = saturatingSubtract(cutoffMillis, TEMP_GRACE_MILLIS)
        var deleted = 0
        for (child in children) {
            val cutoff = when {
                isManagedName(child.name) || isDeadName(child.name) -> cutoffMillis
                isTempName(child.name) -> tempCutoffMillis
                // Syncthing conflict copies of our own files only; foreign ones are left alone.
                isQueueConflictName(child.name) -> cutoffMillis
                else -> continue
            }
            if (!isDirectChildOf(child, rootCanonical)) continue
            if (!child.isFile) continue
            val modified = child.lastModified()
            if (modified <= 0L || modified > cutoff) continue
            if (child.delete()) deleted++
        }
        return deleted
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun ensureRoot(): File {
        val dir = root.absoluteFile
        if (dir.exists() && !dir.isDirectory) throw CourierQueueException.Io()
        val canonical = canonicalRootOrNull() ?: throw CourierQueueException.Io()
        if (!canonical.isDirectory && !canonical.mkdirs() && !canonical.isDirectory) {
            throw CourierQueueException.Io()
        }
        return canonical
    }

    private fun canonicalRootOrNull(): File? = try {
        root.canonicalFile
    } catch (e: IOException) {
        null
    } catch (e: SecurityException) {
        null
    }

    /** A file's canonical parent must be exactly the root: it is a direct child. */
    private fun isDirectChildOf(file: File, rootCanonical: File): Boolean {
        val canonical = try {
            file.canonicalFile
        } catch (e: IOException) {
            return false
        } catch (e: SecurityException) {
            return false
        }
        return canonical.parentFile == rootCanonical
    }

    private fun uniqueFile(make: () -> File): File {
        repeat(MAX_NAME_ATTEMPTS) {
            val candidate = make()
            if (!candidate.exists()) return candidate
        }
        throw CourierQueueException.Io()
    }

    /**
     * Read exactly [length] bytes (a size already validated against the limit) with a
     * single right-sized allocation, then prove the file did not grow in between with
     * one extra byte read. No growable buffer and no final copy.
     */
    private fun readBounded(file: File, length: Long): ByteArray = try {
        FileInputStream(file).use { input ->
            val expected = length.toInt() // readProcessing() checked length <= maxFileBytes <= Int.MAX_VALUE
            val out = ByteArray(expected)
            var offset = 0
            while (offset < expected) {
                val read = input.read(out, offset, expected - offset)
                if (read < 0) throw CourierQueueException.Io()
                offset += read
            }
            // One extra byte: a file that grew after the stat must not be accepted whole.
            if (input.read() != -1) throw CourierQueueException.TooLarge()
            out
        }
    } catch (e: CourierQueueException) {
        throw e
    } catch (e: Exception) {
        throw CourierQueueException.Io()
    }

    /**
     * Read a processing file, retrying once if a concurrent (non-GuardSync) writer
     * changed its size between the stat and the read. A stable bad size still
     * surfaces as [CourierQueueException.TooLarge]/[Malformed] so the caller's retry
     * policy - not this single read - decides when it is permanent.
     */
    private fun readProcessing(file: File): ByteArray {
        var retried = false
        while (true) {
            val length = file.length()
            try {
                if (length <= 0L) throw CourierQueueException.Malformed()
                if (length > maxFileBytes.toLong()) throw CourierQueueException.TooLarge()
                val bytes = readBounded(file, length)
                // A writer may have appended after the extra-byte probe: re-stat once.
                if (!retried && file.length() != length) {
                    retried = true
                    continue
                }
                return bytes
            } catch (e: CourierQueueException) {
                if (!retried && file.length() != length) {
                    retried = true
                    continue
                }
                throw e
            }
        }
    }

    /**
     * Rename a processing file back into the live queue, never overwriting: the
     * original name if free, otherwise a fresh managed name.
     */
    private fun requeueProcessing(processing: File, source: File): Boolean {
        if (!processing.isFile) return false
        if (!source.exists() && processing.renameTo(source)) return true
        val rootCanonical = canonicalRootOrNull() ?: return false
        return try {
            processing.renameTo(uniqueFile { File(rootCanonical, randomHex() + FILE_SUFFIX) })
        } catch (e: CourierQueueException) {
            false
        } catch (e: SecurityException) {
            false
        }
    }

    /** Never overwrites an existing dead copy: `<name>.dead` or `<name>.dead-<random>`. */
    private fun uniqueDeadTarget(rootCanonical: File, liveName: String): File {
        val plain = File(rootCanonical, liveName + DEAD_SUFFIX)
        if (!plain.exists()) return plain
        return uniqueFile { File(rootCanonical, liveName + DEAD_SUFFIX + "-" + randomHex()) }
    }

    /** Zero-padded 16-hex-digit timestamp used in processing names. */
    private fun hex16(value: Long): String = java.lang.Long.toHexString(value).padStart(16, '0')

    private fun isManagedName(name: String): Boolean = MANAGED_NAME.matches(name)

    private fun isTempName(name: String): Boolean = TEMP_NAME.matches(name)

    private fun isDeadName(name: String): Boolean = DEAD_NAME.matches(name)

    private fun isProcessingName(name: String): Boolean = PROCESSING_NAME.matches(name)

    /**
     * A Syncthing conflict copy of one of this queue's own files. Syncthing may append
     * the conflict suffix to the full name or insert it before the extension, so the
     * base is matched as-is and with the queue suffix re-appended. Foreign bases never
     * match.
     */
    private fun isQueueConflictName(name: String): Boolean {
        val marker = name.indexOf(CONFLICT_MARKER)
        if (marker <= 0) return false
        val base = name.substring(0, marker)
        return isManagedName(base) || isTempName(base) || isDeadName(base) ||
            isProcessingName(base) || isManagedName(base + FILE_SUFFIX)
    }

    /** A live queue entry: managed name, direct child of the root, regular file. */
    private fun isQueuedEntry(child: File, rootCanonical: File): Boolean =
        isManagedName(child.name) && isDirectChildOf(child, rootCanonical) && child.isFile

    private fun randomHex(): String {
        val bytes = ByteArray(RANDOM_NAME_BYTES).also { secureRandom.nextBytes(it) }
        val out = StringBuilder(RANDOM_NAME_BYTES * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            out.append(HEX[v ushr 4]).append(HEX[v and 0x0F])
        }
        return out.toString()
    }

    private fun toMillisSaturating(seconds: Long): Long = when {
        seconds > Long.MAX_VALUE / 1000L -> Long.MAX_VALUE
        seconds < Long.MIN_VALUE / 1000L -> Long.MIN_VALUE
        else -> seconds * 1000L
    }

    companion object {
        /** Default cap: a maximum-size sealed envelope. */
        @JvmField
        val DEFAULT_MAX_FILE_BYTES: Int = Envelope.MAX_ENVELOPE_BYTES

        private const val RANDOM_NAME_BYTES = 16
        private const val FILE_SUFFIX = ".gst"
        private const val TEMP_PREFIX = ".tmp-"
        private const val DEAD_SUFFIX = ".dead"
        private const val PROCESSING_INFIX = ".proc-"
        private const val CONFLICT_MARKER = ".sync-conflict-"
        private const val MAX_NAME_ATTEMPTS = 8
        private const val HEX = "0123456789abcdef"

        /** In-flight processing entries older than this are recovered by [list]. */
        private const val PROCESSING_STALE_MILLIS = 10 * 60 * 1000L

        /** Future-dated processing names within this skew are treated as fresh, not stale. */
        private const val PROCESSING_FUTURE_TOLERANCE_MILLIS = 5 * 60 * 1000L

        /** Extra age required before [prune] may delete a (possibly in-flight) temp file. */
        private const val TEMP_GRACE_MILLIS = 60 * 1000L

        private val MANAGED_NAME = Regex("^[0-9a-f]{32}\\.gst$")
        private val PROCESSING_NAME = Regex("^([0-9a-f]{32}\\.gst)\\.proc-([0-9a-f]{16})-[0-9a-f]{32}$")
        private val TEMP_NAME = Regex("^\\.tmp-[0-9a-f]{32}$")
        private val DEAD_NAME = Regex("^[0-9a-f]{32}\\.gst\\.dead(?:-[0-9a-f]{32})?$")

        private val secureRandom = SecureRandom()

        private fun saturatingSubtract(a: Long, b: Long): Long =
            if (a < Long.MIN_VALUE + b) Long.MIN_VALUE else a - b
    }
}

/**
 * Failure modes of [CourierQueue]. Messages are fixed and generic; file contents are
 * never included.
 */
sealed class CourierQueueException(message: String) : Exception(message) {
    /** Path is not a direct, canonically contained child of the queue root with a managed name. */
    class PathRejected : CourierQueueException("path rejected: not a managed queue entry")

    /** File exceeds the configured size limit. */
    class TooLarge : CourierQueueException("file exceeds queue size limit")

    /** File is structurally unusable (e.g. zero length). */
    class Malformed : CourierQueueException("malformed queue file")

    /** Underlying I/O failure (root, write, fsync, rename, read or delete). */
    class Io : CourierQueueException("queue I/O failure")
}
