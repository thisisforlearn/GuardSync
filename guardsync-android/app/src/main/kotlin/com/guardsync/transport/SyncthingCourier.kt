package com.guardsync.transport

import com.guardsync.syncthing.FolderEntry
import com.guardsync.syncthing.FolderType
import com.guardsync.syncthing.SyncthingApi
import com.guardsync.syncthing.SyncthingResult
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/**
 * Courier transport over a Syncthing-shared folder: GuardSync seals, Syncthing only
 * carries.
 *
 * # Division of labor (honest)
 * This class never encrypts, decrypts, or inspects payloads - [Envelope] does that with
 * a caller-owned key. Syncthing is used purely as a replicated directory: [stage]
 * writes a sealed envelope into [CourierQueue] (the local side of a Syncthing folder),
 * Syncthing does the actual network synchronization in its own process, and [drain]
 * reads and consumes what peers delivered. This class cannot make Syncthing sync, and
 * never claims it did: staging succeeds even while Syncthing is down, because the
 * envelope is safely queued on disk and will sync whenever Syncthing runs.
 *
 * # Failure mapping
 * Every operation that can fail returns a [SyncthingResult] (or a [CourierStatus]
 * that says what is wrong); no method throws for runtime failures. A missing
 * Syncthing, TLS misconfiguration, a wrong API key, or a missing folder all degrade
 * to a non-Success result - never a fake success. [drain] is batched and bounded: one
 * call consumes at most [DEFAULT_DRAIN_LIMIT_BYTES]/[DEFAULT_DRAIN_LIMIT_COUNT] by
 * default (or the caller's limits with the overload), so a large backlog cannot be
 * materialized in memory at once. Each returned envelope is two-phase: it is deleted
 * only after the caller acks it, so a crash redelivers at worst (at-least-once).
 * Unreadable entries are retried while their size changes, stable-bad ones are
 * dead-lettered, and a bad file can never abort or lose the rest.
 *
 * # Secrets
 * No key or plaintext ever enters this class: it only sees sealed envelopes, file
 * paths and Syncthing's own config metadata. Status/problem strings come from
 * [SyncthingApi] and are short and secret-free. Nothing is logged.
 *
 * # Threading
 * Blocking (Syncthing REST calls) - call from a background thread. Concurrent calls
 * are safe as long as the [SyncthingApi] and [CourierQueue] instances are; the
 * dead-letter retry counter is a concurrent map.
 */
class SyncthingCourier(
    private val api: SyncthingApi,
    /** Queue rooted at the local path of the Syncthing folder. */
    private val queue: CourierQueue,
    /** Syncthing folder id this courier uses for [status] and the no-arg [ensureFolder]. */
    private val folderId: String,
) {

    /** Consecutive drain failures per queued file name, with the size last observed. */
    private val drainFailures = ConcurrentHashMap<String, FailureState>()

    private data class FailureState(val attempts: Int, val lastLength: Long)

    init {
        require(folderId.isNotBlank()) { "folderId must not be blank" }
    }

    // -----------------------------------------------------------------------
    // Status
    // -----------------------------------------------------------------------

    /**
     * Snapshot of the courier: whether local Syncthing answers, whether [folderId]
     * exists, how many sealed envelopes are waiting locally, and a short secret-free
     * [CourierStatus.problem] when something is wrong. Never throws; never changes
     * anything.
     */
    fun status(): CourierStatus {
        val queued = queue.count()
        if (!api.isAvailable()) {
            return CourierStatus(
                syncthingAvailable = false,
                folderPresent = false,
                queuedCount = queued,
                problem = "Syncthing is not reachable on the local REST API",
            )
        }
        return when (val folder = api.getFolder(folderId)) {
            is SyncthingResult.Success ->
                if (samePath(folder.value.path, queue.root.path)) {
                    CourierStatus(true, true, queued, null)
                } else {
                    CourierStatus(
                        true,
                        true,
                        queued,
                        "folder '$folderId' points at a different path than the courier queue",
                    )
                }
            is SyncthingResult.NotFound ->
                CourierStatus(true, false, queued, "folder '$folderId' is not configured")
            is SyncthingResult.Unavailable ->
                CourierStatus(false, false, queued, folder.message)
            is SyncthingResult.Failed ->
                CourierStatus(true, false, queued, folder.message)
            is SyncthingResult.InvalidInput ->
                CourierStatus(true, false, queued, folder.message)
            is SyncthingResult.AlreadyExists ->
                CourierStatus(true, true, queued, folder.message)
        }
    }

    // -----------------------------------------------------------------------
    // Folder setup
    // -----------------------------------------------------------------------

    /**
     * Ensure a Syncthing folder [id] exists at [path], creating it if absent.
     *
     * Idempotent and non-destructive: if the folder already exists at the same
     * (canonical) path this returns the existing entry as Success; if it exists at a
     * **different** path nothing is modified and a Failed result explains the
     * mismatch. [FolderType.SEND_RECEIVE] is used so envelopes flow both ways;
     * Syncthing performs the actual sync.
     */
    fun ensureFolder(id: String, path: String): SyncthingResult<FolderEntry> {
        val folder = id.trim()
        if (folder.isEmpty()) return SyncthingResult.InvalidInput("folder id must not be blank")
        if (path.isBlank()) return SyncthingResult.InvalidInput("folder path must not be blank")
        return when (val added = api.addFolder(folder, path, type = FolderType.SEND_RECEIVE)) {
            is SyncthingResult.Success -> added
            is SyncthingResult.AlreadyExists -> when (val existing = api.getFolder(folder)) {
                is SyncthingResult.Success ->
                    if (samePath(existing.value.path, path)) {
                        existing
                    } else {
                        SyncthingResult.Failed(null, "folder '$folder' exists with a different path; not modified")
                    }
                is SyncthingResult.Unavailable -> existing
                is SyncthingResult.Failed -> existing
                is SyncthingResult.InvalidInput -> existing
                is SyncthingResult.AlreadyExists -> existing
                is SyncthingResult.NotFound -> existing
            }
            is SyncthingResult.Unavailable -> added
            is SyncthingResult.Failed -> added
            is SyncthingResult.InvalidInput -> added
            is SyncthingResult.NotFound -> added
        }
    }

    /** [ensureFolder] for this courier's [folderId] and the queue root path. */
    fun ensureFolder(): SyncthingResult<FolderEntry> = ensureFolder(folderId, queue.root.path)

    // -----------------------------------------------------------------------
    // Stage / drain
    // -----------------------------------------------------------------------

    /**
     * Queue one sealed [envelope] for Syncthing to carry.
     *
     * Only bytes that pass [Envelope.looksSealed] are accepted, so plaintext (or any
     * non-GuardSync file) cannot be staged by mistake. Success means the complete
     * envelope is atomically visible in the queue and its **contents** were fsynced;
     * the directory entry itself is not fsynced (the API-24-safe `java.io` surface
     * cannot sync a directory), so a sudden power loss may lose the rename - the
     * envelope then simply never appears - but it cannot expose a torn envelope. It
     * does not mean any peer received it: Syncthing syncs the folder asynchronously
     * when it runs.
     */
    fun stage(envelope: ByteArray): SyncthingResult<File> {
        if (!Envelope.looksSealed(envelope)) {
            return SyncthingResult.InvalidInput("not a GuardSync sealed envelope")
        }
        return try {
            SyncthingResult.Success(queue.enqueue(envelope))
        } catch (e: CourierQueueException.TooLarge) {
            SyncthingResult.InvalidInput("envelope exceeds the courier queue size limit")
        } catch (e: CourierQueueException) {
            SyncthingResult.Failed(null, "could not stage envelope in the courier queue")
        }
    }

    /**
     * Open readable queued envelopes for processing, oldest first. The call is
     * **bounded**: it stops once [limitCount] envelopes or [limitBytes] total bytes
     * would be exceeded, leaving the rest on disk for the next call (a single
     * envelope is always allowed when the queue is non-empty, so a caller whose limit
     * is smaller than one file still makes progress). Defaults cap one call at
     * [DEFAULT_DRAIN_LIMIT_BYTES]/[DEFAULT_DRAIN_LIMIT_COUNT].
     *
     * Each result is a [CourierQueue.PendingEnvelope] already renamed out of the live
     * queue: the caller must [CourierQueue.PendingEnvelope.ack] it only after its
     * bytes were durably handled, or [CourierQueue.PendingEnvelope.release] it. A
     * crash before ack leaves the entry in the processing area, where it is recovered
     * and redelivered later (at-least-once: duplicates possible, silent loss not).
     *
     * Unreadable entries never abort the drain. Entries whose size keeps changing
     * (e.g. a non-GuardSync writer mid-write) are retried; an entry is dead-lettered
     * only after [MAX_DRAIN_ATTEMPTS] TooLarge/Malformed failures with a stable size,
     * or immediately for a rejected path. I/O and security failures never count
     * toward dead-lettering (they are retried indefinitely). Dead files are kept for
     * recovery and removed by [CourierQueue.prune]. This method never throws for file
     * failures.
     *
     * The caller must authenticate each result's bytes with [Envelope.open] before
     * trusting them - files in a shared folder are untrusted input.
     */
    @JvmOverloads
    fun drain(
        limitBytes: Long = DEFAULT_DRAIN_LIMIT_BYTES,
        limitCount: Int = DEFAULT_DRAIN_LIMIT_COUNT,
    ): List<CourierQueue.PendingEnvelope> {
        require(limitBytes > 0L) { "limitBytes must be positive" }
        require(limitCount > 0) { "limitCount must be positive" }
        val out = ArrayList<CourierQueue.PendingEnvelope>()
        var total = 0L
        for (file in queue.list()) {
            if (out.size >= limitCount) break
            // Reserve room before reading; the first envelope is always attempted.
            if (out.isNotEmpty() && file.length() > limitBytes - total) break
            try {
                val pending = queue.beginConsume(file)
                drainFailures.remove(file.name)
                out.add(pending)
                total += pending.bytes.size
                if (total >= limitBytes) break
            } catch (e: CourierQueueException.PathRejected) {
                deadLetter(file)
            } catch (e: Exception) {
                // Only TooLarge/Malformed with a stable size may dead-letter; I/O and
                // security failures are transient/unknown and reset the counter.
                recordFailure(file, e)
            }
        }
        pruneFailureState()
        return out
    }

    /**
     * Records a failure. Only content-shape failures ([CourierQueueException.TooLarge],
     * [CourierQueueException.Malformed]) count, and only while the size is unchanged;
     * anything else (I/O, security, unknown) resets the entry instead of dead-lettering.
     */
    private fun recordFailure(file: File, e: Exception) {
        if (e !is CourierQueueException.TooLarge && e !is CourierQueueException.Malformed) {
            drainFailures.remove(file.name)
            return
        }
        val length = file.length()
        val state = synchronized(drainFailures) {
            val old = drainFailures[file.name]
            val next = if (old == null || old.lastLength != length) {
                FailureState(1, length) // size moved (or first sight): restart the count
            } else {
                FailureState(old.attempts + 1, length)
            }
            drainFailures[file.name] = next
            next
        }
        if (state.attempts >= MAX_DRAIN_ATTEMPTS) deadLetter(file)
    }

    /** Dead-letters [file]; keeps the retry counter if the rename failed (so it is retried). */
    private fun deadLetter(file: File): Boolean {
        val moved = queue.deadLetter(file)
        if (moved) drainFailures.remove(file.name)
        return moved
    }

    /** Drop counters for names that disappeared, so the map cannot grow without bound. */
    private fun pruneFailureState() {
        if (drainFailures.isEmpty()) return
        val root = queue.root
        val keys = drainFailures.keys.iterator()
        while (keys.hasNext()) {
            if (!File(root, keys.next()).exists()) keys.remove()
        }
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun samePath(a: String, b: String): Boolean {
        val first = canonical(a)
        val second = canonical(b)
        return if (File.separatorChar == '\\') {
            first.equals(second, ignoreCase = true)
        } else {
            first == second
        }
    }

    private fun canonical(path: String): String = try {
        File(path).canonicalPath
    } catch (e: IOException) {
        File(path).absolutePath
    } catch (e: SecurityException) {
        File(path).absolutePath
    }

    companion object {
        /**
         * Default per-[drain] byte cap: 8 MiB, i.e. several maximum-size (~1 MiB)
         * envelopes. Keeps one call's peak memory bounded regardless of backlog.
         */
        const val DEFAULT_DRAIN_LIMIT_BYTES: Long = 8L * 1024 * 1024

        /** Default per-[drain] envelope cap. */
        const val DEFAULT_DRAIN_LIMIT_COUNT: Int = 64

        /** Stable failures tolerated before a queued file is dead-lettered. */
        private const val MAX_DRAIN_ATTEMPTS = 3
    }
}

/**
 * Honest snapshot from [SyncthingCourier.status]. Contains no secrets.
 *
 * @property syncthingAvailable local Syncthing answered its REST API.
 * @property folderPresent the courier folder is configured (and, when
 *   [problem] is null, points at the queue path).
 * @property queuedCount sealed envelopes waiting locally (independent of Syncthing).
 * @property problem short, secret-free description of what is wrong, or `null`.
 */
data class CourierStatus(
    val syncthingAvailable: Boolean,
    val folderPresent: Boolean,
    val queuedCount: Int,
    val problem: String?,
)
