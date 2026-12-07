// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import android.os.Handler
import android.os.Looper
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * One background thread for keystore, crypto and QR work, plus a main-thread poster.
 *
 * Android Keystore calls can block on hardware round-trips and QR generation is CPU-heavy, so
 * [PairingScreen] never runs them on the UI thread. The worker is a daemon thread so a stuck
 * platform call cannot keep the process alive.
 *
 * Every task and every posted block runs inside a top-level catch: an unexpected throwable is
 * handed to [onUncaught] instead of escaping the worker/main callback and killing the process.
 * [shutdown] is a cancellation token: it rejects new work, interrupts the running task
 * ([ExecutorService.shutdownNow]) and removes every callback still queued on the main thread, so
 * a destroyed activity is not retained by pending posts. Tasks queued with an [execute]
 * `onDiscard` cleanup get that cleanup run when shutdown drops them, so wipeable resources held
 * by never-run tasks are still released. Long-running tasks should check
 * `Thread.currentThread().isInterrupted` and stop early.
 */
class BackgroundWork(
    /** Invoked on the failing thread; must not throw. */
    private val onUncaught: ((Throwable) -> Unit)? = null,
) {

    private val lock = Any()
    private var shutdown = false

    private val executor: ExecutorService =
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, THREAD_NAME).apply { isDaemon = true }
        }

    private val mainHandler: Handler = Handler(Looper.getMainLooper())

    /** Cleanup for queued tasks that have not started; drained by [shutdown]. */
    private val discards = ConcurrentHashMap<Runnable, () -> Unit>()

    /**
     * Queue [task] on the background thread. [onDiscard], when given, runs if this task is
     * dropped by [shutdown] before it starts (e.g. to wipe a passphrase copy it captured).
     * Throws if this instance was shut down.
     */
    fun execute(onDiscard: (() -> Unit)? = null, task: () -> Unit) {
        synchronized(lock) {
            if (shutdown) throw RejectedExecutionException("background work was shut down")
        }
        lateinit var wrapper: Runnable
        wrapper = Runnable {
            if (onDiscard != null) discards.remove(wrapper)
            try {
                task()
            } catch (t: Throwable) {
                if (t is VirtualMachineError) throw t
                onUncaught?.invoke(t)
            }
        }
        if (onDiscard != null) discards[wrapper] = onDiscard
        try {
            executor.execute(wrapper)
        } catch (e: RejectedExecutionException) {
            // Lost a race with shutdown: release the captured resource now.
            if (onDiscard != null && discards.remove(wrapper) != null) onDiscard()
            throw e
        }
    }

    /**
     * Run [block] on the main thread.
     *
     * @return true when it was queued; false when this instance is already shut down, in which
     * case [block] will never run and the caller must dispose its result itself.
     */
    fun postToMain(block: () -> Unit): Boolean = postToMainDelayed(0L, block) != null

    /**
     * Run [block] on the main thread after [delayMillis], unless shut down first.
     *
     * @return the cancellable token for [cancelMain], or null when already shut down.
     */
    fun postToMainDelayed(delayMillis: Long, block: () -> Unit): Runnable? {
        val runnable = Runnable {
            // Re-check: shutdown may have raced the dequeued callback.
            if (isShutdown()) return@Runnable
            try {
                block()
            } catch (t: Throwable) {
                if (t is VirtualMachineError) throw t
                onUncaught?.invoke(t)
            }
        }
        synchronized(lock) {
            if (shutdown) return null
            mainHandler.postDelayed(runnable, delayMillis)
        }
        return runnable
    }

    /** Remove one pending main-thread callback previously returned by [postToMainDelayed]. */
    fun cancelMain(runnable: Runnable?) {
        if (runnable == null) return
        synchronized(lock) { mainHandler.removeCallbacks(runnable) }
    }

    private fun isShutdown(): Boolean = synchronized(lock) { shutdown }

    /**
     * Stop accepting work, interrupt the running task, drop queued main-thread callbacks and
     * run the discard cleanup of queued tasks that never start.
     *
     * A task that ignores interruption still finishes, but its result can no longer reach a
     * destroyed screen because every callback re-checks the shutdown flag.
     */
    fun shutdown() {
        synchronized(lock) {
            shutdown = true
            mainHandler.removeCallbacksAndMessages(null)
        }
        for (dropped in executor.shutdownNow()) {
            val discard = discards.remove(dropped) ?: continue
            runCatching { discard() }
        }
    }

    private companion object {
        const val THREAD_NAME = "guardsync-pairing-work"
    }
}
