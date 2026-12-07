package com.guardsync.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * ZXing-backed [CameraQrScanner.QrDecoder] for tightly-packed 8-bit luminance frames.
 *
 * Pure JVM types only (ZXing core, no Android framework), so it works both behind
 * [CameraQrScanner] on-device and in plain JVM unit tests. Input must be one byte per pixel,
 * row-major, `width * height` bytes with **no** row/pixel stride padding — exactly what
 * [CameraQrScanner] extracts from the camera Y plane.
 *
 * # Safety / privacy
 *  - **No logging and no retention**: the frame, intermediate bitmap, and decoded text are all
 *    local to [decode]; nothing is stored on the instance or printed.
 *  - **Bounded input**: dimensions must be positive, `width * height` must equal the buffer
 *    length, and each side must be at most [MAX_DIMENSION], so a hostile frame cannot trigger
 *    oversized allocations.
 *  - **Fail-closed**: every ZXing/parse exception is swallowed and `null` is returned. The
 *    caller sees "no QR found", never an exception detail.
 *  - **Frame skipping**: if [decode] is called again while a decode is still running (e.g. a
 *    slow frame on another thread), the new frame is dropped with `null` instead of piling up.
 *
 * ZXing's [BinaryBitmap]/[PlanarYUVLuminanceSource] are plain Java heap objects without native
 * resources; they are released simply by dropping the local references when [decode] returns.
 * The hints and reader are created once per instance (they are immutable after setup), so each
 * frame reuses them.
 */
class QrDecoderZxing : CameraQrScanner.QrDecoder {

    /** QR-only reader; `TRY_HARDER` is intentionally not set (it only adds cost for QR). */
    private val reader = MultiFormatReader().apply { setHints(HINTS) }

    /** True while a frame is being decoded; a second concurrent frame is dropped. */
    private val busy = AtomicBoolean(false)

    /**
     * Decode one QR code from `luminance`.
     *
     * @param luminance tightly-packed `width*height` 8-bit luma (Y), row-major; not logged.
     * @param width frame width in pixels.
     * @param height frame height in pixels.
     * @return decoded QR text, or `null` for invalid arguments, when no QR decodes, or when
     *   another decode is still in flight.
     */
    override fun decode(luminance: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0) return null
        if (width > MAX_DIMENSION || height > MAX_DIMENSION) return null
        if (width.toLong() * height.toLong() != luminance.size.toLong()) return null
        if (!busy.compareAndSet(false, true)) return null
        return try {
            val source = PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            reader.decode(bitmap).text
        } catch (e: Exception) {
            // ZXing throws checked ReaderExceptions for "not found", and malformed input can
            // surface as runtime exceptions; both mean "no QR here". Never propagate details.
            null
        } finally {
            busy.set(false)
        }
    }

    private companion object {
        /** Per-side cap; with 8-bit luma this bounds a frame to 64 MiB. */
        const val MAX_DIMENSION = 8192

        /** Fixed, immutable hints: QR only, no rotation-retry cost from TRY_HARDER. */
        val HINTS: Map<DecodeHintType, Any> = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        )
    }
}
