package com.guardsync.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * JVM tests for [CourierQueue]: atomic writes, listing order, consume, prune,
 * size bounds, and path-traversal / symlink rejection.
 */
class CourierQueueTest {

    @get:Rule
    val temp = TemporaryFolder()

    private fun queue(maxFileBytes: Int = CourierQueue.DEFAULT_MAX_FILE_BYTES): CourierQueue =
        CourierQueue(temp.newFolder(), maxFileBytes)

    private fun managedName(seed: Int): String = "%032x".format(seed) + ".gst"

    private fun tempName(seed: Int): String = ".tmp-" + "%032x".format(seed)

    private fun processingName(pending: CourierQueue.PendingEnvelope, createdMillis: Long): File =
        File(
            pending.processingFile.parentFile,
            pending.source.name + ".proc-" + "%016x".format(createdMillis) + "-" + "%032x".format(7),
        )

    /** Rename a pending processing file to an old-timestamp processing name (simulated crash). */
    private fun makeStale(pending: CourierQueue.PendingEnvelope): File {
        val stale = processingName(pending, 1_000L)
        assertTrue(pending.processingFile.renameTo(stale))
        return stale
    }

    private fun managedFile(queue: CourierQueue, name: String, modified: Long): File {
        queue.root.mkdirs()
        val file = File(queue.root, name)
        file.writeBytes(byteArrayOf(1))
        assertTrue(file.setLastModified(modified))
        return file
    }

    // ------------------------------------------------------------------ enqueue

    @Test
    fun enqueueWritesOpaqueFileWithExactBytes() {
        val queue = queue()
        val payload = "sealed envelope bytes".toByteArray()
        val file = queue.enqueue(payload)
        assertTrue(file.isFile)
        assertEquals(queue.root, file.parentFile)
        assertTrue(file.name.matches(Regex("^[0-9a-f]{32}\\.gst$")))
        assertArrayEquals(payload, file.readBytes())
        assertEquals(listOf(file), queue.list())
    }

    @Test
    fun enqueueLeavesNoTempFiles() {
        val queue = queue()
        queue.enqueue(ByteArray(64) { it.toByte() })
        val names = queue.root.listFiles()!!.map { it.name }
        assertEquals(1, names.size)
        assertFalse(names.any { it.startsWith(".tmp-") })
    }

    @Test
    fun enqueueRejectsEmptyAndOversize() {
        val queue = queue(maxFileBytes = 4)
        assertThrows(CourierQueueException.TooLarge::class.java) { queue.enqueue(ByteArray(0)) }
        assertThrows(CourierQueueException.TooLarge::class.java) { queue.enqueue(ByteArray(5)) }
    }

    @Test
    fun rootIsCreatedLazily() {
        val root = File(temp.root, "nested/deeper")
        assertFalse(root.exists())
        val queue = CourierQueue(root)
        assertTrue(queue.list().isEmpty())
        queue.enqueue(byteArrayOf(1, 2, 3))
        assertTrue(root.isDirectory)
    }

    // ------------------------------------------------------------------ list

    @Test
    fun listIsNewestLastAndIgnoresForeignNames() {
        val queue = queue()
        // Managed names are deliberately anti-correlated with mtime: the lexicographically
        // first name is the newest file, so a name-based sort would produce the wrong order.
        val newest = managedFile(queue, "00000000000000000000000000000000.gst", 3_000_000L)
        val middle = managedFile(queue, "88888888888888888888888888888888.gst", 2_000_000L)
        val oldest = managedFile(queue, "ffffffffffffffffffffffffffffffff.gst", 1_000_000L)
        File(queue.root, "notes.txt").writeText("not ours")
        File(queue.root, ".tmp-orphan").writeBytes(byteArrayOf(1))
        assertEquals(listOf(oldest, middle, newest), queue.list())
        // Prove the expectation is not merely lexicographic name order.
        assertEquals(
            listOf(newest.name, middle.name, oldest.name),
            listOf(oldest, middle, newest).map { it.name }.sorted(),
        )
    }

    @Test
    fun countMatchesListWithoutSorting() {
        val queue = queue()
        queue.enqueue(byteArrayOf(1))
        queue.enqueue(byteArrayOf(2))
        File(queue.root, "foreign.txt").writeText("x")
        assertEquals(2, queue.count())
        assertEquals(queue.list().size, queue.count())
    }

    @Test
    fun countIsZeroForMissingRoot() {
        assertEquals(0, CourierQueue(File(temp.root, "missing")).count())
    }

    // ------------------------------------------------------------------ two-phase consume

    @Test
    fun beginConsumeHoldsFileUntilAck() {
        val queue = queue()
        val payload = "consume me".toByteArray()
        val file = queue.enqueue(payload)
        val pending = queue.beginConsume(file)
        assertArrayEquals(payload, pending.bytes)
        assertFalse(file.exists())
        assertTrue(pending.processingFile.isFile)
        assertTrue(queue.list().isEmpty())
        assertTrue(pending.ack())
        assertFalse(pending.processingFile.exists())
        assertFalse(pending.ack()) // idempotent: only the first finish succeeds
    }

    @Test
    fun releaseRequeuesUnackedEnvelope() {
        val queue = queue()
        val payload = "release me".toByteArray()
        val file = queue.enqueue(payload)
        val pending = queue.beginConsume(file)
        assertTrue(pending.release())
        assertTrue(file.isFile)
        assertEquals(listOf(file), queue.list())
        assertFalse(pending.release())
    }

    @Test
    fun staleProcessingEntriesAreRecovered() {
        val queue = queue()
        val payload = "recover me".toByteArray()
        val file = queue.enqueue(payload)
        val pending = queue.beginConsume(file)
        val stale = makeStale(pending)
        assertEquals(1, queue.recoverProcessing(olderThanMillis = 60_000L))
        assertTrue(file.isFile)
        assertFalse(stale.exists())
        assertFalse(pending.ack()) // old handle cannot delete the recovered entry
        val again = queue.beginConsume(file)
        assertArrayEquals(payload, again.bytes)
        assertTrue(again.release())
    }

    @Test
    fun listRecoversStaleProcessingEntries() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1))
        val pending = queue.beginConsume(file)
        makeStale(pending)
        assertEquals(listOf(file), queue.list())
    }

    @Test
    fun freshProcessingEntriesAreNotRecovered() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1))
        val pending = queue.beginConsume(file)
        assertEquals(0, queue.recoverProcessing(olderThanMillis = 60_000L))
        assertFalse(file.exists())
        assertTrue(pending.processingFile.isFile)
        assertTrue(pending.ack())
    }

    @Test
    fun boundedFutureProcessingNameIsNotRecovered() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1))
        val pending = queue.beginConsume(file)
        val now = System.currentTimeMillis()
        // Ordinary clock skew (well inside the tolerance) must not expire the lease.
        val skewed = processingName(pending, now + 60_000L)
        assertTrue(pending.processingFile.renameTo(skewed))
        assertEquals(0, queue.recoverProcessing(olderThanMillis = 60_000L))
        assertTrue(skewed.exists())
        // A far-future/malformed timestamp is stale, never immortal.
        val farFuture = processingName(pending, now + 24L * 60L * 60L * 1000L)
        assertTrue(skewed.renameTo(farFuture))
        assertEquals(1, queue.recoverProcessing(olderThanMillis = 60_000L))
        assertTrue(file.exists())
    }

    @Test
    fun releaseWhenOriginalNameIsOccupiedRequeuesUnderFreshName() {
        val queue = queue()
        val payload = "mine".toByteArray()
        val file = queue.enqueue(payload)
        val pending = queue.beginConsume(file)
        // Someone (or a redelivery) recreated the original name while it was processing.
        file.writeBytes("other".toByteArray())
        assertTrue(pending.release())
        assertArrayEquals("other".toByteArray(), file.readBytes())
        val requeued = queue.list().filter { it != file }
        assertEquals(1, requeued.size)
        val again = queue.beginConsume(requeued.single())
        assertArrayEquals(payload, again.bytes)
        assertTrue(again.ack())
    }

    @Test
    fun concurrentBeginConsumeHasExactlyOneWinner() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1, 2, 3))
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val start = CountDownLatch(1)
            val done = CountDownLatch(threads)
            val winners = Collections.synchronizedList(ArrayList<CourierQueue.PendingEnvelope>())
            repeat(threads) {
                pool.execute {
                    start.await()
                    try {
                        winners.add(queue.beginConsume(file))
                    } catch (e: Exception) {
                        // Losing the rename race is the expected outcome.
                    } finally {
                        done.countDown()
                    }
                }
            }
            start.countDown()
            assertTrue(done.await(10, TimeUnit.SECONDS))
            assertEquals(1, winners.size)
            assertTrue(winners.single().release())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun beginConsumeRejectsOversizeFile() {
        val queue = queue(maxFileBytes = 8)
        val file = File(queue.root.also { it.mkdirs() }, managedName(1))
        file.writeBytes(ByteArray(9))
        assertThrows(CourierQueueException.TooLarge::class.java) { queue.beginConsume(file) }
        assertTrue(file.exists()) // put back, not lost
    }

    @Test
    fun beginConsumeRejectsEmptyFile() {
        val queue = queue()
        val file = File(queue.root.also { it.mkdirs() }, managedName(2))
        file.writeBytes(ByteArray(0))
        assertThrows(CourierQueueException.Malformed::class.java) { queue.beginConsume(file) }
        assertTrue(file.exists())
    }

    @Test
    fun beginConsumeAcceptsFileAtExactLimit() {
        val queue = queue(maxFileBytes = 4)
        val payload = byteArrayOf(1, 2, 3, 4)
        val file = queue.enqueue(payload)
        val pending = queue.beginConsume(file)
        assertArrayEquals(payload, pending.bytes)
        assertTrue(pending.ack())
        assertFalse(file.exists())
    }

    @Test
    fun beginConsumeRejectsForeignName() {
        val queue = queue()
        val file = File(queue.root.also { it.mkdirs() }, "plain.txt")
        file.writeText("hello")
        assertThrows(CourierQueueException.PathRejected::class.java) { queue.beginConsume(file) }
        assertTrue(file.exists())
    }

    // ------------------------------------------------------------------ path safety

    @Test
    fun beginConsumeRejectsPathOutsideRoot() {
        val queue = queue()
        val outside = temp.newFolder()
        val evil = File(outside, managedName(3))
        evil.writeBytes(byteArrayOf(1, 2, 3))
        assertThrows(CourierQueueException.PathRejected::class.java) { queue.beginConsume(evil) }
        assertThrows(CourierQueueException.PathRejected::class.java) {
            queue.beginConsume(File(queue.root, "../" + outside.name + "/" + evil.name))
        }
        assertTrue(evil.exists())
    }

    @Test
    fun beginConsumeRejectsSymlinkEscapingRoot() {
        val queue = queue()
        queue.root.mkdirs()
        val outside = temp.newFolder()
        val target = File(outside, "target.bin")
        target.writeBytes(byteArrayOf(9, 9))
        val link = File(queue.root, managedName(4))
        try {
            Files.createSymbolicLink(link.toPath(), target.toPath())
        } catch (e: Exception) {
            Assume.assumeNoException("symlinks are not supported on this platform", e)
        }
        assertThrows(CourierQueueException.PathRejected::class.java) { queue.beginConsume(link) }
        assertTrue(target.exists())
    }

    // ------------------------------------------------------------------ dead letter

    @Test
    fun deadLetterMovesManagedFileOutOfLiveQueue() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1, 2, 3))
        assertTrue(queue.deadLetter(file))
        assertFalse(file.exists())
        val dead = File(queue.root, file.name + ".dead")
        assertTrue(dead.isFile)
        assertTrue(queue.list().isEmpty())
        assertEquals(0, queue.count())
        assertFalse(queue.deadLetter(dead)) // only live managed entries can be dead-lettered
    }

    @Test
    fun deadLetterRejectsForeignName() {
        val queue = queue()
        queue.root.mkdirs()
        val foreign = File(queue.root, "notes.txt")
        foreign.writeText("x")
        assertFalse(queue.deadLetter(foreign))
        assertTrue(foreign.exists())
    }

    @Test
    fun deadLetterNeverOverwritesAnExistingDeadCopy() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1, 2, 3))
        assertTrue(queue.deadLetter(file))
        val firstDead = File(queue.root, file.name + ".dead")
        val firstBytes = firstDead.readBytes()
        // A new live entry with the same name must not clobber the first dead copy.
        file.writeBytes(byteArrayOf(4, 5, 6))
        assertTrue(queue.deadLetter(file))
        assertFalse(file.exists())
        assertArrayEquals(firstBytes, firstDead.readBytes())
        val deadCopies = queue.root.listFiles()!!.filter { it.name.startsWith(file.name + ".dead") }
        assertEquals(2, deadCopies.size)
    }

    // ------------------------------------------------------------------ prune

    @Test
    fun pruneDeletesOnlyOldManagedFiles() {
        val queue = queue()
        val old = queue.enqueue("old".toByteArray())
        val fresh = queue.enqueue("fresh".toByteArray())
        assertTrue(old.setLastModified(1_000_000L))
        assertTrue(fresh.setLastModified(100_000_000L))
        // A foreign file, even an old one, is never the queue's to delete.
        val oldForeign = File(queue.root, "notes.txt").apply { writeText("keep me") }
        assertTrue(oldForeign.setLastModified(1_000_000L))
        // now = 100_000 s, max age = 3_600 s -> cutoff 96_400 s = 96_400_000 ms.
        assertEquals(1, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertFalse(old.exists())
        assertTrue(fresh.exists())
        assertTrue(oldForeign.exists())
        assertEquals("keep me", oldForeign.readText())
    }

    @Test
    fun pruneRemovesAbandonedTempFiles() {
        val queue = queue()
        queue.root.mkdirs()
        val orphan = File(queue.root, tempName(6))
        orphan.writeBytes(byteArrayOf(1))
        assertTrue(orphan.setLastModified(1_000L))
        assertEquals(1, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertFalse(orphan.exists())
    }

    @Test
    fun pruneKeepsForeignTempLikeFiles() {
        val queue = queue()
        queue.root.mkdirs()
        val foreign = File(queue.root, ".tmp-orphan")
        foreign.writeBytes(byteArrayOf(1))
        assertTrue(foreign.setLastModified(1_000L))
        assertEquals(0, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertTrue(foreign.exists())
    }

    @Test
    fun pruneKeepsInFlightTempFileDuringGracePeriod() {
        val queue = queue()
        queue.root.mkdirs()
        val inFlight = File(queue.root, tempName(7))
        inFlight.writeBytes(byteArrayOf(1))
        // cutoff = 96_400_000 ms; this is past it but inside the 60 s temp grace.
        assertTrue(inFlight.setLastModified(96_390_000L))
        assertEquals(0, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertTrue(inFlight.exists())
        // Two minutes later the grace has passed and it is collected as abandoned.
        assertEquals(1, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_120L))
        assertFalse(inFlight.exists())
    }

    @Test
    fun pruneLeavesProcessingEntries() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1))
        val pending = queue.beginConsume(file)
        // Old enough for the managed cutoff, but processing files are lease-owned.
        assertTrue(pending.processingFile.setLastModified(1_000L))
        assertEquals(0, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertTrue(pending.processingFile.exists())
        assertTrue(pending.release())
    }

    @Test
    fun pruneRemovesOnlyConflictCopiesOfQueueFiles() {
        val queue = queue()
        queue.root.mkdirs()
        val appended = File(queue.root, managedName(8) + ".sync-conflict-20240101-120000-ABCDEFG")
        val inserted = File(queue.root, "%032x".format(9) + ".sync-conflict-20240101-120000-ABCDEFG.gst")
        val foreign = File(queue.root, "notes.txt.sync-conflict-20240101-120000-ABCDEFG")
        for (f in listOf(appended, inserted, foreign)) {
            f.writeBytes(byteArrayOf(1))
            assertTrue(f.setLastModified(1_000L))
        }
        assertEquals(2, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertFalse(appended.exists())
        assertFalse(inserted.exists())
        assertTrue(foreign.exists())
    }

    @Test
    fun pruneKeepsFilesWithUnknownTimestamp() {
        val queue = queue()
        queue.root.mkdirs()
        val file = File(queue.root, managedName(5))
        file.writeBytes(byteArrayOf(1))
        assertTrue(file.setLastModified(0L))
        assertEquals(0, queue.prune(maxAgeSecs = 0L, nowUnix = Long.MAX_VALUE))
        assertTrue(file.exists())
    }

    @Test
    fun pruneRemovesOldDeadLetteredFiles() {
        val queue = queue()
        val file = queue.enqueue(byteArrayOf(1))
        assertTrue(queue.deadLetter(file))
        val dead = File(queue.root, file.name + ".dead")
        assertTrue(dead.setLastModified(1_000L))
        assertEquals(1, queue.prune(maxAgeSecs = 3_600L, nowUnix = 100_000L))
        assertFalse(dead.exists())
    }

    @Test
    fun pruneRejectsNegativeAge() {
        val queue = queue()
        assertThrows(IllegalArgumentException::class.java) { queue.prune(-1L, 100L) }
    }
}
