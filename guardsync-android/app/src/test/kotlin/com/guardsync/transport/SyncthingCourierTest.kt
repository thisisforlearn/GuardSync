package com.guardsync.transport

import com.guardsync.syncthing.SyncthingApi
import com.guardsync.syncthing.SyncthingResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * JVM tests for [SyncthingCourier]. Syncthing is intentionally unreachable (loopback
 * port 1): these tests verify honest degradation plus the local queue behavior that
 * works without Syncthing.
 */
class SyncthingCourierTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val key = ByteArray(Envelope.KEY_LEN) { it.toByte() }

    /** Points at loopback but nothing listens there, so every REST call fails fast. */
    private fun unreachableApi(): SyncthingApi = SyncthingApi(
        apiKey = "test-only-key",
        host = "127.0.0.1",
        port = 1,
        tls = false,
        connectTimeoutMs = 500,
        readTimeoutMs = 500,
    )

    private fun courier(queue: CourierQueue = CourierQueue(temp.newFolder())): SyncthingCourier =
        SyncthingCourier(unreachableApi(), queue, FOLDER_ID)

    private fun sealed(counter: Long): ByteArray =
        Envelope.seal(key, "message-$counter".toByteArray(), counter, 1_000L)

    // ------------------------------------------------------------------ stage

    @Test
    fun stageRejectsUnsealedBytes() {
        val queue = CourierQueue(temp.newFolder())
        val result = courier(queue).stage("not a sealed envelope".toByteArray())
        assertTrue(result is SyncthingResult.InvalidInput)
        assertTrue(queue.list().isEmpty())
    }

    @Test
    fun stageQueuesSealedEnvelope() {
        val queue = CourierQueue(temp.newFolder())
        val envelope = sealed(1L)
        val result = courier(queue).stage(envelope)
        assertTrue(result is SyncthingResult.Success)
        val file = when (result) {
            is SyncthingResult.Success -> result.value
            else -> throw AssertionError("expected Success")
        }
        assertArrayEquals(envelope, file.readBytes())
        assertEquals(1, queue.list().size)
    }

    @Test
    fun stageMapsQueueLimitToInvalidInput() {
        val queue = CourierQueue(temp.newFolder(), maxFileBytes = 8)
        val result = courier(queue).stage(sealed(1L))
        assertTrue(result is SyncthingResult.InvalidInput)
    }

    // ------------------------------------------------------------------ drain

    @Test
    fun drainReturnsQueuedEnvelopesAndClearsQueue() {
        val queue = CourierQueue(temp.newFolder())
        val courier = courier(queue)
        val first = sealed(1L)
        val second = sealed(2L)
        courier.stage(first)
        courier.stage(second)
        val drained = courier.drain()
        assertEquals(2, drained.size)
        assertTrue(drained.any { it.bytes.contentEquals(first) })
        assertTrue(drained.any { it.bytes.contentEquals(second) })
        // Two-phase: the live queue is empty, but nothing is deleted before ack.
        assertTrue(queue.list().isEmpty())
        assertTrue(drained.all { it.processingFile.isFile })
        assertTrue(drained.all { it.ack() })
        assertTrue(drained.none { it.processingFile.exists() })
        assertTrue(courier.drain().isEmpty())
    }

    @Test
    fun drainRespectsCountLimitAndLeavesTheRestQueued() {
        val queue = CourierQueue(temp.newFolder())
        val courier = courier(queue)
        repeat(3) { courier.stage(sealed(it.toLong())) }
        val first = courier.drain(limitCount = 2)
        assertEquals(2, first.size)
        assertEquals(1, queue.count())
        first.forEach { assertTrue(it.ack()) }
        val second = courier.drain(limitCount = 2)
        assertEquals(1, second.size)
        second.forEach { assertTrue(it.ack()) }
        assertTrue(queue.list().isEmpty())
    }

    @Test
    fun drainRespectsByteLimitAndLeavesTheRestQueued() {
        val queue = CourierQueue(temp.newFolder())
        val courier = courier(queue)
        courier.stage(sealed(1L))
        courier.stage(sealed(2L))
        val oneEnvelope = queue.list().first().length()
        val first = courier.drain(limitBytes = oneEnvelope)
        assertEquals(1, first.size)
        assertEquals(1, queue.count())
        first.forEach { assertTrue(it.ack()) }
        val second = courier.drain(limitBytes = oneEnvelope)
        assertEquals(1, second.size)
        second.forEach { assertTrue(it.ack()) }
        assertTrue(queue.list().isEmpty())
    }

    @Test
    fun drainRejectsNonPositiveLimits() {
        val courier = courier()
        assertThrows(IllegalArgumentException::class.java) { courier.drain(limitBytes = 0L) }
        assertThrows(IllegalArgumentException::class.java) { courier.drain(limitCount = 0) }
    }

    @Test
    fun drainDeadLettersEntriesOnlyAfterStableFailures() {
        val queue = CourierQueue(temp.newFolder(), maxFileBytes = 8)
        val oversized = queue.enqueue(ByteArray(8))
        // Grow the file past the queue limit after the fact: it can never be read.
        java.io.FileOutputStream(oversized, true).use { it.write(ByteArray(1)) }
        val courier = courier(queue)
        // Stable size: retried, then dead-lettered on the third failed drain.
        repeat(2) {
            assertTrue(courier.drain().isEmpty())
            assertTrue(oversized.exists())
        }
        assertTrue(courier.drain().isEmpty())
        assertFalse(oversized.exists())
        val dead = java.io.File(queue.root, oversized.name + ".dead")
        assertTrue(dead.isFile)
        // Never retried, never resurrected.
        assertTrue(courier.drain().isEmpty())
        assertTrue(dead.isFile)
        assertTrue(queue.list().isEmpty())
    }

    @Test
    fun drainRetriesFileThatIsStillBeingWritten() {
        val queue = CourierQueue(temp.newFolder())
        queue.root.mkdirs()
        val file = java.io.File(queue.root, "%032x.gst".format(11))
        file.writeBytes(ByteArray(0)) // a writer created the file but has not written yet
        val courier = courier(queue)
        assertTrue(courier.drain().isEmpty())
        assertTrue(file.exists()) // not dead-lettered after one empty read
        val envelope = sealed(3L)
        file.writeBytes(envelope) // writer finished
        val drained = courier.drain()
        assertEquals(1, drained.size)
        assertArrayEquals(envelope, drained.single().bytes)
        assertTrue(drained.single().ack())
    }

    @Test
    fun drainFailureCounterResetsWhenFileSizeChanges() {
        val queue = CourierQueue(temp.newFolder(), maxFileBytes = 8)
        val file = queue.enqueue(ByteArray(8))
        java.io.FileOutputStream(file, true).use { it.write(1) } // 9 bytes: too large
        val courier = courier(queue)
        repeat(2) { assertTrue(courier.drain().isEmpty()) }
        java.io.FileOutputStream(file, true).use { it.write(1) } // 10 bytes: size moved
        assertTrue(courier.drain().isEmpty())
        assertTrue(file.exists()) // counter restarted, not dead-lettered
        repeat(2) { assertTrue(courier.drain().isEmpty()) }
        assertFalse(file.exists()) // stable for three drains -> dead-lettered
    }

    @Test
    fun drainFailureStateDropsNamesThatDisappeared() {
        val queue = CourierQueue(temp.newFolder(), maxFileBytes = 8)
        val file = queue.enqueue(ByteArray(8))
        java.io.FileOutputStream(file, true).use { it.write(1) }
        val courier = courier(queue)
        assertTrue(courier.drain().isEmpty())
        assertEquals(1, failureCount(courier))
        assertTrue(file.delete())
        courier.drain()
        assertEquals(0, failureCount(courier))
    }

    @Test
    fun drainReturnsGoodEnvelopesAfterABadOne() {
        val queue = CourierQueue(temp.newFolder(), maxFileBytes = 8)
        val bad = queue.enqueue(ByteArray(8))
        java.io.FileOutputStream(bad, true).use { it.write(1) } // permanently too large
        val good = queue.enqueue(byteArrayOf(1, 2, 3))
        assertTrue(bad.setLastModified(1_000L))
        assertTrue(good.setLastModified(2_000L))
        val drained = courier(queue).drain()
        assertEquals(1, drained.size)
        assertArrayEquals(byteArrayOf(1, 2, 3), drained.single().bytes)
        assertTrue(drained.single().ack())
        assertTrue(bad.exists()) // retried, not dead-lettered on the first failure
    }

    @Test
    fun ioAndSecurityFailuresDoNotCountTowardDeadLettering() {
        val queue = CourierQueue(temp.newFolder())
        queue.root.mkdirs()
        val file = java.io.File(queue.root, "%032x.gst".format(12)).apply { writeBytes(ByteArray(3)) }
        val courier = courier(queue)
        recordFailure(courier, file, CourierQueueException.TooLarge())
        assertEquals(1, failureCount(courier))
        recordFailure(courier, file, CourierQueueException.Io())
        assertEquals(0, failureCount(courier))
        recordFailure(courier, file, CourierQueueException.Malformed())
        assertEquals(1, failureCount(courier))
        recordFailure(courier, file, SecurityException("denied"))
        assertEquals(0, failureCount(courier))
    }

    private fun recordFailure(courier: SyncthingCourier, file: java.io.File, e: Exception) {
        val method = SyncthingCourier::class.java.getDeclaredMethod(
            "recordFailure",
            java.io.File::class.java,
            Exception::class.java,
        )
        method.isAccessible = true
        method.invoke(courier, file, e)
    }

    private fun failureCount(courier: SyncthingCourier): Int {
        val field = SyncthingCourier::class.java.getDeclaredField("drainFailures")
        field.isAccessible = true
        return (field.get(courier) as Map<*, *>).size
    }

    // ------------------------------------------------------------------ status

    @Test
    fun statusCountsQueuedEnvelopesWithUnreachableSyncthing() {
        val queue = CourierQueue(temp.newFolder())
        val courier = courier(queue)
        courier.stage(sealed(1L))
        courier.stage(sealed(2L))
        val status = courier.status()
        assertEquals(2, status.queuedCount)
        // Nothing listens on 127.0.0.1:1 in the test environment: Syncthing must be unavailable.
        assertFalse(status.syncthingAvailable)
        assertFalse(status.folderPresent)
        assertNotNull(status.problem)
    }

    // ------------------------------------------------------------------ ensureFolder

    @Test
    fun ensureFolderRejectsBlankInput() {
        val courier = courier()
        assertTrue(courier.ensureFolder(" ", "path") is SyncthingResult.InvalidInput)
        assertTrue(courier.ensureFolder("id", " ") is SyncthingResult.InvalidInput)
    }

    @Test
    fun ensureFolderMapsUnreachableSyncthingToUnavailable() {
        val courier = courier()
        val result = courier.ensureFolder(FOLDER_ID, temp.newFolder("shared").absolutePath)
        assertFalse(result is SyncthingResult.Success)
    }

    @Test
    fun ensureFolderWithoutArgumentsUsesFolderIdAndQueueRoot() {
        val courier = courier()
        val result = courier.ensureFolder()
        assertFalse(result is SyncthingResult.Success)
    }

    companion object {
        private const val FOLDER_ID = "guardsync-courier"
    }
}
