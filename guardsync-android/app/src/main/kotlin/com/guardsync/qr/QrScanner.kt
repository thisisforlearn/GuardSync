// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.qr

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import com.guardsync.R
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Camera2 QR **scan pipeline**. No secret logging, no persistence.
 *
 * # Scope (honest)
 * This wires a Camera2 capture session, extracts per-frame **luminance** (Y plane) and hands it
 * to a caller-supplied [QrDecoder]. [QrDecoderZxing] is the ready-made ZXing implementation in
 * this package; [QrDecoder.Noop] remains available for callers that want the unwired state.
 *
 * # Threading
 * [start] and [stop] may be called from any thread, including the UI thread: lifecycle
 * transitions are serialized by an internal lock, camera size negotiation/open and teardown run
 * on background threads owned here (never on the caller's thread), and decode work runs on a
 * dedicated single-thread analysis executor. [QrScanListener] callbacks are delivered on a
 * background thread (analysis or camera handler), **not** the main thread; hop to the main
 * thread before touching UI.
 *
 * Frames are copied into reusable luma/row buffers and at most one decode is in flight at a
 * time; newer frames are dropped while a decode runs (the [ImageReader] itself keeps only the
 * latest buffered image, so stale frames are dropped oldest-first).
 *
 * # No secrets / no logging
 * Raw frames, extracted luminance, decoded text, and any sealed pairing payload are **never**
 * logged, stored, or sent anywhere. Decoded text is delivered only to [QrScanListener]. Sealed
 * payloads still require `QrPairing.openSealed(...)` with the caller's key; scanning yields text.
 *
 * # Caller responsibilities (not handled here; no shared-file edits)
 *  - Add `android.permission.CAMERA` to the manifest and request it at runtime.
 *  - Choose a camera id (see [availableCameraIds]) and provide a preview [Surface] if desired.
 *  - Feed decoded pairing text to `QrPairing.openSealed`; verify `QrPairing.safetyNumber`.
 */
class CameraQrScanner(
    private val context: Context,
    private val decoder: QrDecoder,
    private val listener: QrScanListener,
    /** Optional preview surface; QR analysis uses an internal [ImageReader]. */
    private val previewSurface: Surface? = null,
    /** Requested upper bound for analysis; the closest supported smaller YUV size is used. */
    private val analysisWidth: Int = 1280,
    private val analysisHeight: Int = 720,
) {

    /** Image→text decoder hook. Implement to add real QR decoding; returns `null` if no QR found. */
    fun interface QrDecoder {
        /**
         * @param luminance tightly-packed `width*height` 8-bit luma (Y), row-major; **not** logged.
         * @return decoded QR text, or `null` if none found.
         */
        fun decode(luminance: ByteArray, width: Int, height: Int): String?

        companion object {
            /** Honest placeholder: no QR decoder wired. Never returns a value; never logs. */
            val Noop: QrDecoder = QrDecoder { _, _, _ -> null }
        }
    }

    fun interface QrScanListener {
        fun onScanResult(result: QrScanResult)
    }

    /** Scan outcome. Carries no secrets; sealed payload (if any) is just scanned text. */
    sealed class QrScanResult {
        /** A QR was decoded to `text`. **Not** a verified pairing; call [QrPairing.openSealed]. */
        data class Decoded(val text: String) : QrScanResult()
        /** Camera/framework error; no secret detail. */
        data class Error(val message: String) : QrScanResult()
    }

    private val cameraManager: CameraManager? =
        context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager

    /** Serializes every lifecycle transition and guards all fields below. */
    private val lock = Any()

    // ---- lifecycle state, all guarded by [lock] ----
    private var running = false
    private var generation = 0
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var thread: HandlerThread? = null
    private var analysis: ExecutorService? = null
    private var analysisInFlight = false
    private var lumaBuffer: ByteArray? = null
    private var rowBuffer: ByteArray? = null

    /** True while [CameraManager.openCamera] may still deliver a callback for this run. */
    private var opening = false

    /** True while a detached run is still being closed on the cleanup executor. */
    private var cleanupPending = false

    /**
     * A start that arrived while cleanup was pending. Cancelled by [stop] and only run if the
     * epoch is unchanged when cleanup finishes, so a later stop always wins.
     */
    private var pendingStart: PendingStart? = null

    /** Incremented by every [stop]; lets a queued start detect that it was cancelled. */
    private var epoch = 0

    /** Negotiated analysis size for this run; 640x480 is retried once on configure failure. */
    private var frameWidth = analysisWidth
    private var frameHeight = analysisHeight
    private var retriedSmallSize = false

    /**
     * IDs of back/front/etc cameras; empty if none.
     *
     * This performs a blocking binder call: call it from a background thread, not the UI thread.
     */
    fun availableCameraIds(): List<String> =
        try {
            cameraManager?.cameraIdList?.toList() ?: emptyList()
        } catch (e: CameraAccessException) {
            emptyList()
        } catch (e: IllegalStateException) {
            // A disconnected camera service can throw unchecked exceptions; no camera then.
            emptyList()
        }

    /**
     * Convenience: pick a back-facing camera id, else first, else `null`.
     *
     * This performs blocking binder calls ([availableCameraIds] + characteristics): call it from
     * a background thread, not the UI thread.
     */
    fun pickCameraId(): String? {
        val manager = cameraManager ?: return null
        val ids = availableCameraIds()
        for (id in ids) {
            val lens = try {
                manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING)
            } catch (e: CameraAccessException) {
                null
            } catch (e: IllegalArgumentException) {
                null // the camera was disconnected between enumeration and lookup
            }
            if (lens == CameraCharacteristics.LENS_FACING_BACK) return id
        }
        return ids.firstOrNull()
    }

    /**
     * Start scanning on `cameraId`. Caller must already hold `CAMERA` permission.
     * No-op-safe if already started (a second call never creates a second thread/session);
     * call [stop] first to restart. If a previous run is still being torn down, this start is
     * serialized behind that cleanup and is cancelled by any later [stop]. Nothing is logged.
     */
    fun start(cameraId: String) {
        synchronized(lock) {
            if (running) return
            if (cleanupPending) {
                // L8/L9: never overlap a new run with pending teardown; run after it instead.
                pendingStart = PendingStart(cameraId, epoch)
                return
            }
        }
        startInternal(cameraId, expectedEpoch = null)
    }

    /** Actually creates the run. [expectedEpoch] guards a start queued behind cleanup. */
    @SuppressLint("MissingPermission")
    private fun startInternal(cameraId: String, expectedEpoch: Int?) {
        if (synchronized(lock) { running }) return

        // Camera work gets its own looper; the caller (often the UI thread) never blocks on it.
        // Daemon: even if a camera-open callback never arrives, this thread cannot keep the
        // process alive.
        val ht = HandlerThread("qr-scanner").apply {
            isDaemon = true
            start()
        }
        val h = Handler(ht.looper)
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, ANALYSIS_THREAD_NAME).apply { isDaemon = true }
        }

        val gen: Int = synchronized(lock) {
            if (running || (expectedEpoch != null && expectedEpoch != epoch)) {
                // Lost a race with another start, or a stop cancelled this queued start.
                ht.quitSafely()
                executor.shutdownNow()
                return
            }
            running = true
            val next = ++generation
            thread = ht
            analysis = executor
            analysisInFlight = false
            lumaBuffer = null
            rowBuffer = null
            opening = true
            retriedSmallSize = false
            frameWidth = analysisWidth
            frameHeight = analysisHeight
            next
        }

        // Everything camera-related runs on the scanner thread: size negotiation, ImageReader
        // creation and openCamera are blocking binder/allocator calls.
        val posted = h.post {
            try {
                if (!synchronized(lock) { gen == generation && running }) {
                    h.looper.quitSafely()
                    return@post
                }
                val manager = cameraManager
                if (manager == null) {
                    failRun(gen, h, context.getString(R.string.qr_error_camera_unavailable))
                    return@post
                }
                val size = chooseAnalysisSize(cameraId)
                val ir = try {
                    ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
                } catch (e: IllegalArgumentException) {
                    failRun(gen, h, context.getString(R.string.qr_error_invalid_size))
                    return@post
                }
                synchronized(lock) {
                    if (gen != generation || !running) {
                        ir.close()
                        h.looper.quitSafely()
                        return@post
                    }
                    frameWidth = size.width
                    frameHeight = size.height
                    reader = ir
                    ir.setOnImageAvailableListener(
                        { imageReader -> onImageAvailable(gen, imageReader) },
                        h,
                    )
                }
                try {
                    manager.openCamera(cameraId, stateCallback(gen, h), h)
                } catch (e: CameraAccessException) {
                    failRun(gen, h, context.getString(R.string.qr_error_camera_access))
                } catch (e: SecurityException) {
                    // CAMERA permission not granted by caller; honest, no secret, no logging.
                    failRun(gen, h, context.getString(R.string.qr_error_camera_permission))
                } catch (e: IllegalArgumentException) {
                    // Invalid camera id / handler; no secret detail.
                    failRun(gen, h, context.getString(R.string.qr_error_camera_start))
                }
            } catch (t: Throwable) {
                // M5: an unexpected throwable on this looper must not kill the process.
                if (t is VirtualMachineError) throw t
                failRun(gen, h, context.getString(R.string.qr_error_unexpected))
            }
        }
        if (!posted) {
            // The looper was already quitting; release everything this start created.
            synchronized(lock) { if (gen == generation) opening = false }
            stop()
        }
    }

    /**
     * Closest supported YUV_420_888 size not larger than the requested 720p bound.
     *
     * Runs on the scanner thread: [CameraCharacteristics] is a blocking binder call. Falls back
     * to the smallest supported size (or the requested size when the map is unavailable), so the
     * [ImageReader] is never created at a size the camera cannot stream.
     */
    private fun chooseAnalysisSize(cameraId: String): Size {
        val manager = cameraManager ?: return Size(analysisWidth, analysisHeight)
        val maxArea = analysisWidth.toLong() * analysisHeight.toLong()
        val sizes: Array<Size> = try {
            manager.getCameraCharacteristics(cameraId)
                .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                ?.getOutputSizes(ImageFormat.YUV_420_888)
                ?: emptyArray()
        } catch (e: CameraAccessException) {
            emptyArray()
        } catch (e: SecurityException) {
            emptyArray()
        } catch (e: IllegalArgumentException) {
            // The camera can be disconnected between enumeration and this lookup.
            emptyArray()
        }
        if (sizes.isEmpty()) return Size(analysisWidth, analysisHeight)
        fun area(size: Size): Long = size.width.toLong() * size.height
        return sizes
            .filter { it.width > 0 && it.height > 0 && area(it) <= maxArea }
            .maxByOrNull { area(it) }
            ?: sizes.minByOrNull { area(it) }!!
    }

    /** Abandon the current run after a synchronous setup failure. Runs on the scanner thread. */
    private fun failRun(gen: Int, handler: Handler, message: String) {
        synchronized(lock) { if (gen == generation) opening = false }
        reportIfCurrent(gen, message)
        stopIfCurrent(gen)
        releaseRunIfOver(gen, handler)
    }

    private fun stateCallback(gen: Int, handler: Handler): CameraDevice.StateCallback =
        object : CameraDevice.StateCallback() {
            override fun onOpened(cam: CameraDevice) {
                val proceed = synchronized(lock) {
                    if (gen == generation) opening = false
                    if (gen == generation && running) {
                        device = cam
                        // Re-check after the assignment: stop() may have flipped running just
                        // before we took the lock.
                        running
                    } else {
                        false
                    }
                }
                if (!proceed) {
                    // stop() (or a newer run) owns the teardown; close this camera here and let
                    // the looper quit once nothing else is pending.
                    cam.close()
                    releaseRunIfOver(gen, handler)
                    return
                }
                createSession(gen, cam, handler)
            }

            override fun onDisconnected(cam: CameraDevice) {
                cam.close()
                synchronized(lock) { if (gen == generation) opening = false }
                stopIfCurrent(gen)
                releaseRunIfOver(gen, handler)
            }

            override fun onError(cam: CameraDevice, error: Int) {
                cam.close()
                synchronized(lock) { if (gen == generation) opening = false }
                reportIfCurrent(gen, context.getString(R.string.qr_error_camera, error))
                stopIfCurrent(gen)
                releaseRunIfOver(gen, handler)
            }
        }

    private fun createSession(gen: Int, cam: CameraDevice, handler: Handler) {
        val ir: ImageReader = synchronized(lock) {
            if (gen != generation || !running) return
            reader ?: return
        }
        try {
            val targets = ArrayList<Surface>(2)
            targets.add(ir.surface)
            previewSurface?.let { targets.add(it) }
            @Suppress("DEPRECATION")
            cam.createCaptureSession(targets, object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(sess: CameraCaptureSession) {
                    val accepted = synchronized(lock) {
                        if (gen == generation && running) {
                            session = sess
                            // Re-check after the assignment; stop() cannot interleave inside
                            // this lock, but a stale generation must never be accepted.
                            running
                        } else {
                            false
                        }
                    }
                    if (!accepted) {
                        runCatching { sess.close() }
                        return
                    }
                    val req = try {
                        cam.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                            targets.forEach { addTarget(it) }
                            set(
                                CaptureRequest.CONTROL_AF_MODE,
                                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
                            )
                        }.build()
                    } catch (e: Exception) {
                        reportIfCurrent(gen, context.getString(R.string.qr_error_capture))
                        stopIfCurrent(gen)
                        return
                    }
                    try {
                        sess.setRepeatingRequest(req, null, handler)
                    } catch (e: Exception) {
                        // Repeating request failed: report and stop instead of leaving an open,
                        // useless camera.
                        reportIfCurrent(gen, context.getString(R.string.qr_error_capture))
                        stopIfCurrent(gen)
                    }
                }

                override fun onConfigureFailed(sess: CameraCaptureSession) {
                    runCatching { sess.close() }
                    // One retry at a smaller, widely supported size before giving up: a size
                    // listed by the stream configuration map can still fail to configure.
                    val retry = synchronized(lock) {
                        if (gen == generation && running && !retriedSmallSize &&
                            frameWidth.toLong() * frameHeight > SMALL_AREA
                        ) {
                            retriedSmallSize = true
                            true
                        } else {
                            false
                        }
                    }
                    if (!retry) {
                        reportIfCurrent(gen, context.getString(R.string.qr_error_configure))
                        stopIfCurrent(gen)
                        return
                    }
                    val smaller = try {
                        ImageReader.newInstance(
                            SMALL_SIZE.width,
                            SMALL_SIZE.height,
                            ImageFormat.YUV_420_888,
                            2,
                        )
                    } catch (e: IllegalArgumentException) {
                        null
                    }
                    var old: ImageReader? = null
                    val retried = synchronized(lock) {
                        if (smaller != null && gen == generation && running) {
                            old = reader
                            reader = smaller
                            frameWidth = SMALL_SIZE.width
                            frameHeight = SMALL_SIZE.height
                            smaller.setOnImageAvailableListener(
                                { imageReader -> onImageAvailable(gen, imageReader) },
                                handler,
                            )
                            true
                        } else {
                            false
                        }
                    }
                    old?.close()
                    if (retried) {
                        createSession(gen, cam, handler)
                    } else {
                        smaller?.close()
                        reportIfCurrent(gen, context.getString(R.string.qr_error_configure))
                        stopIfCurrent(gen)
                    }
                }
            }, handler)
        } catch (e: CameraAccessException) {
            reportIfCurrent(gen, context.getString(R.string.qr_error_session))
            stopIfCurrent(gen)
        } catch (e: IllegalStateException) {
            // Usually the camera/session/reader was closed concurrently by stop(). Only when
            // this run is still current is it a real failure worth reporting and stopping for.
            if (isCurrent(gen)) {
                reportIfCurrent(gen, context.getString(R.string.qr_error_session))
                stopIfCurrent(gen)
            }
        } catch (e: IllegalArgumentException) {
            reportIfCurrent(gen, context.getString(R.string.qr_error_session))
            stopIfCurrent(gen)
        }
    }

    /**
     * Camera-thread entry point for a new frame. Copies luminance into reusable buffers, then
     * hands the single in-flight decode to the analysis executor; frames arriving while a
     * decode runs are dropped.
     */
    private fun onImageAvailable(gen: Int, ir: ImageReader) {
        val image = try { ir.acquireLatestImage() } catch (e: Exception) { null } ?: return
        var claimed = false
        try {
            val job = synchronized(lock) {
                if (gen != generation || !running || analysisInFlight) return
                val executor = analysis ?: return
                analysisInFlight = true
                claimed = true
                val width = image.width
                val height = image.height
                AnalysisJob(
                    executor = executor,
                    luma = reusableLuma(width, height),
                    row = reusableRow(image.planes[0].rowStride),
                    width = width,
                    height = height,
                )
            }
            try {
                copyLuminance(image, job.luma, job.row)
            } catch (e: Throwable) {
                // Truncated plane or unexpected buffer state: drop this frame, never submit a
                // partial buffer.
                return
            }
            job.executor.execute {
                try {
                    // Interruption is checked here, on the analysis thread, which is the only
                    // thread shutdownNow() interrupts (the camera thread is never interrupted).
                    if (Thread.currentThread().isInterrupted) return@execute
                    val text = try {
                        decoder.decode(job.luma, job.width, job.height)
                    } catch (e: Exception) {
                        null
                    }
                    if (text != null && !Thread.currentThread().isInterrupted && isCurrent(gen)) {
                        listener.onScanResult(QrScanResult.Decoded(text))
                    }
                } finally {
                    synchronized(lock) { if (gen == generation) analysisInFlight = false }
                }
            }
            // The analysis task now owns the buffers and resets the in-flight flag.
            claimed = false
        } catch (e: RejectedExecutionException) {
            // stop() shut the analysis executor down between the check and the submit.
        } finally {
            image.close() // always release; frames never retained/logged
            if (claimed) synchronized(lock) { if (gen == generation) analysisInFlight = false }
        }
    }

    /** Reuse the luma buffer across frames; a restart allocates a fresh one. Caller holds lock. */
    private fun reusableLuma(width: Int, height: Int): ByteArray {
        val needed = width * height
        val existing = lumaBuffer
        if (existing != null && existing.size == needed) return existing
        return ByteArray(needed).also { lumaBuffer = it }
    }

    /** Reuse the row buffer across frames. Caller holds lock. */
    private fun reusableRow(rowStride: Int): ByteArray {
        val existing = rowBuffer
        if (existing != null && existing.size >= rowStride) return existing
        return ByteArray(rowStride).also { rowBuffer = it }
    }

    /**
     * Copy the Y plane into a tightly-packed luma buffer (drops row/pixel stride padding).
     *
     * A short row or truncated plane is zero-filled instead of being left with pixels from the
     * previous frame: decoding blank pixels fails cleanly, while stale pixels could decode a
     * ghost image of an earlier QR.
     */
    private fun copyLuminance(image: Image, out: ByteArray, rowBuf: ByteArray) {
        val w = image.width
        val h = image.height
        val plane = image.planes[0]
        val buffer = plane.buffer
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        var pos = 0
        for (row in 0 until h) {
            val rowStart = row * rowStride
            if (rowStart >= buffer.limit()) {
                // Truncated plane: blank the remaining rows.
                out.fill(0, pos, out.size)
                break
            }
            buffer.position(rowStart)
            val toRead = minOf(rowStride, buffer.remaining())
            buffer.get(rowBuf, 0, toRead)
            val cols = if (pixelStride == 1) {
                minOf(w, toRead)
            } else {
                minOf(w, toRead / pixelStride)
            }
            if (pixelStride == 1) {
                System.arraycopy(rowBuf, 0, out, pos, cols)
            } else {
                for (col in 0 until cols) out[pos + col] = rowBuf[col * pixelStride]
            }
            if (cols < w) out.fill(0, pos + cols, pos + w)
            pos += w
        }
    }

    /** True only for the live run; a restarted scanner must ignore stale callbacks. */
    private fun isCurrent(gen: Int): Boolean = synchronized(lock) { gen == generation && running }

    private fun reportIfCurrent(gen: Int, message: String) {
        if (isCurrent(gen)) listener.onScanResult(QrScanResult.Error(message))
    }

    private fun stopIfCurrent(gen: Int) {
        val current = synchronized(lock) { gen == generation }
        if (current) stop()
    }

    /**
     * Quit the run's looper once it is over and no camera-open callback is still pending.
     * [stop] cannot quit while [opening] is true (the callback would be lost and the camera
     * leaked), so the callback path finishes the job.
     */
    private fun releaseRunIfOver(gen: Int, handler: Handler) {
        val quit = synchronized(lock) {
            if (gen == generation) !running && !opening else true
        }
        if (quit) handler.looper.quitSafely()
    }

    /**
     * Stop scanning and release camera/session/reader/executor.
     *
     * Idempotent and safe from any thread. The state swap is synchronous under a lock; the
     * potentially blocking closes and looper teardown run on a shared background cleanup
     * thread, so this never blocks the UI thread. A start queued behind this cleanup is
     * cancelled, and if `openCamera` never calls back the looper is quit after a timeout.
     */
    fun stop() {
        val teardown = synchronized(lock) {
            epoch++ // a stop always cancels a start queued behind cleanup
            pendingStart = null
            if (!running && device == null && session == null && reader == null &&
                thread == null && analysis == null
            ) {
                return
            }
            running = false
            val pending = Teardown(
                session = session,
                device = device,
                reader = reader,
                thread = thread,
                analysis = analysis,
                opening = opening,
            )
            session = null
            device = null
            reader = null
            thread = null
            analysis = null
            analysisInFlight = false
            lumaBuffer = null
            rowBuffer = null
            opening = false
            cleanupPending = true
            pending
        }
        CLEANUP.execute {
            try {
                runCatching { teardown.session?.close() }
                runCatching { teardown.device?.close() }
                runCatching { teardown.reader?.close() }
                teardown.analysis?.shutdownNow()
                if (teardown.opening) {
                    // If openCamera never calls back, quit the looper after a bounded wait so
                    // the thread cannot leak forever. Residual leak, stated exactly: a callback
                    // arriving after this timeout is dropped by the quitting looper and the
                    // CameraDevice stays open until the process dies - the client never got a
                    // handle, so it cannot close it. The alternative is an unbounded thread
                    // leak on every failed open, so the bounded wait is deliberate.
                    val looper = teardown.thread?.looper
                    if (looper != null) {
                        Handler(looper).postDelayed({ looper.quitSafely() }, OPEN_CALLBACK_TIMEOUT_MS)
                    }
                } else {
                    runCatching { teardown.thread?.quitSafely() }
                }
            } finally {
                val next = synchronized(lock) {
                    cleanupPending = false
                    val pending = pendingStart
                    pendingStart = null
                    if (pending != null && pending.epoch == epoch) pending else null
                }
                if (next != null) startInternal(next.cameraId, expectedEpoch = next.epoch)
            }
        }
    }

    /** A start waiting for pending cleanup; [epoch] detects a later stop. */
    private class PendingStart(val cameraId: String, val epoch: Int)

    /** Resources detached by [stop] and closed off the caller thread. */
    private class Teardown(
        val session: CameraCaptureSession?,
        val device: CameraDevice?,
        val reader: ImageReader?,
        val thread: HandlerThread?,
        val analysis: ExecutorService?,
        val opening: Boolean,
    )

    /** One frame handed from the camera thread to the analysis executor. */
    private class AnalysisJob(
        val executor: ExecutorService,
        val luma: ByteArray,
        val row: ByteArray,
        val width: Int,
        val height: Int,
    )

    private companion object {
        const val ANALYSIS_THREAD_NAME = "qr-analysis"

        /** Widely supported fallback tried once when the negotiated size fails to configure. */
        val SMALL_SIZE = Size(640, 480)
        const val SMALL_AREA = 640L * 480L

        /** Bounded wait for a camera-open callback before the looper is quit anyway. */
        const val OPEN_CALLBACK_TIMEOUT_MS = 5_000L

        /**
         * Teardown can be triggered from the UI thread or the camera thread and must never
         * block either; a shared daemon thread owns the blocking closes. It is shared so a
         * stalled close cannot pin one thread per scanner instance.
         */
        val CLEANUP: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "qr-scanner-cleanup").apply { isDaemon = true }
        }
    }
}
