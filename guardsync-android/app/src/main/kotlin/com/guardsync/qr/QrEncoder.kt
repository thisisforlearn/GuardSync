package com.guardsync.qr

/**
 * Self-contained QR Code generator (ISO/IEC 18004), **pure Kotlin**, no Android/framework and no
 * external dependency. Byte mode, automatic version 1..40 selection, configurable error-correction
 * level, automatic mask selection by penalty score. Output is a [QrMatrix] of modules; rendering
 * (e.g. Android `Bitmap`, see `QrBitmap.kt`) is separate. Nothing is logged; input need not be
 * secret, but no secret is persisted.
 *
 * Tables in `QrTables.kt` (RS blocks + alignment patterns) are the canonical ISO/IEC 18004 values.
 * Reed-Solomon is over GF(2^8) with primitive polynomial `x^8+x^4+x^3+x^2+1` (0x11D).
 */
object QrEncoder {

    /** Max UTF-8 byte length that still fits in a version-40 code at [QrEcc.LOW]. */
    const val MAX_DATA_BYTES = 2953

    /**
     * Encode `text` (UTF-8 byte mode) into a [QrMatrix].
     * @throws QrPairingException.TooLarge if it does not fit in version 40.
     */
    fun encode(text: String, ecc: QrEcc = QrEcc.MEDIUM): QrMatrix =
        encodeBytes(text.toByteArray(Charsets.UTF_8), ecc)

    fun encodeBytes(data: ByteArray, ecc: QrEcc = QrEcc.MEDIUM): QrMatrix {
        val version = chooseVersion(data.size, ecc)
        val bits = buildBitStream(data, version, ecc)
        val codewords = interleave(bits, version, ecc)
        return draw(version, ecc, codewords)
    }

    // ---------- version selection ----------

    private fun chooseVersion(dataLen: Int, ecc: QrEcc): Int {
        for (v in 1..40) {
            val capacityBits = numDataCodewords(v, ecc) * 8
            val needed = 4 + charCountBits(v) + dataLen * 8
            if (needed <= capacityBits) return v
        }
        throw QrPairingException.TooLarge("data does not fit in QR version 40 at ecc=$ecc")
    }

    private fun charCountBits(version: Int): Int = if (version <= 9) 8 else 16

    // ---------- bit stream ----------

    private fun buildBitStream(data: ByteArray, version: Int, ecc: QrEcc): BooleanArray {
        val capacity = numDataCodewords(version, ecc) * 8
        val out = BitSink()
        out.append(0x4, 4) // byte mode
        out.append(data.size, charCountBits(version))
        for (b in data) out.append(b.toInt() and 0xFF, 8)
        // terminator up to 4 zero bits
        val remaining = capacity - out.size
        out.append(0, minOf(4, maxOf(0, remaining)))
        // pad to byte boundary
        while (out.size % 8 != 0) out.append(0, 1)
        // pad bytes 0xEC 0x11
        var pad = 0xEC
        while (out.size < capacity) {
            out.append(pad, 8)
            pad = pad xor (0xEC xor 0x11)
        }
        check(out.size == capacity)
        return out.toArray()
    }

    // ---------- Reed-Solomon + interleaving ----------

    private fun numDataCodewords(version: Int, ecc: QrEcc): Int {
        val blocks = RS_BLOCKS[version - 1][ecc.ordinal4]
        var data = 0
        var i = 0
        while (i < blocks.size) { data += blocks[i] * blocks[i + 2]; i += 3 }
        return data
    }

    private fun interleave(dataBits: BooleanArray, version: Int, ecc: QrEcc): ByteArray {
        val dataCw = ByteArray(dataBits.size / 8) { i ->
            var v = 0
            for (j in 0 until 8) if (dataBits[i * 8 + j]) v = v or (1 shl (7 - j))
            v.toByte()
        }
        val totalCodewords = numRawDataModules(version) / 8
        val numEc = totalCodewords - dataCw.size
        val blocksInfo = RS_BLOCKS[version - 1][ecc.ordinal4]

        // split into blocks
        val numBlocks = run { var n = 0; var i = 0; while (i < blocksInfo.size) { n += blocksInfo[i]; i += 3 }; n }
        val dataBlocks = arrayOfNulls<ByteArray>(numBlocks)
        val ecBlocks = arrayOfNulls<ByteArray>(numBlocks)
        val blockEcLen = numEc / numBlocks

        var dataOffset = 0
        var blockIdx = 0
        var i = 0
        while (i < blocksInfo.size) {
            val count = blocksInfo[i]
            val totalPer = blocksInfo[i + 1]
            val dataPer = blocksInfo[i + 2]
            val ecPer = totalPer - dataPer
            check(ecPer == blockEcLen) { "RS table inconsistency" }
            // Same generator for every block in this group: compute it once, not per block.
            val generator = rsGeneratorPoly(ecPer)
            repeat(count) {
                val block = dataCw.copyOfRange(dataOffset, dataOffset + dataPer)
                dataOffset += dataPer
                dataBlocks[blockIdx] = block
                ecBlocks[blockIdx] = rsRemainder(block, generator)
                blockIdx++
            }
            i += 3
        }

        // interleave data, then EC
        val result = ByteArray(totalCodewords)
        var w = 0
        val maxDataPer = dataBlocks.maxOf { it!!.size }
        for (k in 0 until maxDataPer) {
            for (b in dataBlocks) if (k < b!!.size) { result[w] = b[k]; w++ }
        }
        val maxEc = ecBlocks.maxOf { it!!.size }
        for (k in 0 until maxEc) {
            for (b in ecBlocks) if (k < b!!.size) { result[w] = b[k]; w++ }
        }
        check(w == totalCodewords) { "interleave length mismatch: $w != $totalCodewords" }
        return result
    }

    // ---------- matrix ----------

    private fun draw(version: Int, ecc: QrEcc, codewords: ByteArray): QrMatrix {
        val size = 17 + version * 4
        val modules = BooleanArray(size * size)
        val isFunction = BooleanArray(size * size)

        fun set(x: Int, y: Int, dark: Boolean, fn: Boolean = true) {
            if (x < 0 || y < 0 || x >= size || y >= size) return
            modules[y * size + x] = dark
            if (fn) isFunction[y * size + x] = true
        }

        // finder patterns + separators
        drawFinder(set = ::set, size = size, cx = 3, cy = 3)
        drawFinder(set = ::set, size = size, cx = size - 4, cy = 3)
        drawFinder(set = ::set, size = size, cx = 3, cy = size - 4)

        // timing patterns
        for (i in 8 until size - 8) {
            set(6, i, i % 2 == 0)
            set(i, 6, i % 2 == 0)
        }

        // alignment patterns
        val align = ALIGNMENT_PATTERN_POSITIONS[version - 1]
        val numAlign = align.size
        for (ai in 0 until numAlign) {
            for (aj in 0 until numAlign) {
                val overlapFinder =
                    (ai == 0 && aj == 0) ||
                        (ai == 0 && aj == numAlign - 1) ||
                        (ai == numAlign - 1 && aj == 0)
                if (!overlapFinder) drawAlignment(::set, align[ai], align[aj])
            }
        }

        // version info (v >= 7)
        if (version >= 7) {
            val bits = versionInfoBits(version)
            for (i in 0 until 18) {
                val bit = getBit(bits, i)
                val a = size - 11 + i % 3
                val b = i / 3
                set(a, b, bit)
                set(b, a, bit)
            }
        }

        // reserve + dummy format info
        drawFormatBits(::set, size, ecc, 0)

        // data zigzag
        drawData(modules, isFunction, size, codewords)

        // choose mask by penalty
        var bestMask = 0
        var bestPenalty = Int.MAX_VALUE
        for (mask in 0..7) {
            applyMask(modules, isFunction, size, mask)
            drawFormatBits(::set, size, ecc, mask)
            val penalty = penaltyScore(modules, size)
            if (penalty < bestPenalty) { bestPenalty = penalty; bestMask = mask }
            applyMask(modules, isFunction, size, mask) // undo (XOR is symmetric)
        }
        applyMask(modules, isFunction, size, bestMask)
        drawFormatBits(::set, size, ecc, bestMask)

        return QrMatrix(size, modules)
    }

    private inline fun drawFinder(set: (Int, Int, Boolean, Boolean) -> Unit, size: Int, cx: Int, cy: Int) {
        for (dy in -4..4) {
            for (dx in -4..4) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                set(cx + dx, cy + dy, dist != 2 && dist != 4, true)
            }
        }
    }

    private inline fun drawAlignment(set: (Int, Int, Boolean, Boolean) -> Unit, cx: Int, cy: Int) {
        for (dy in -2..2) for (dx in -2..2) {
            set(cx + dx, cy + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1, true)
        }
    }

    private fun drawFormatBits(set: (Int, Int, Boolean, Boolean) -> Unit, size: Int, ecc: QrEcc, mask: Int) {
        val bits = formatInfoBits(ecc, mask)
        // first copy
        for (i in 0..5) set(8, i, getBit(bits, i), true)
        set(8, 7, getBit(bits, 6), true)
        set(8, 8, getBit(bits, 7), true)
        set(7, 8, getBit(bits, 8), true)
        for (i in 9 until 15) set(14 - i, 8, getBit(bits, i), true)
        // second copy
        for (i in 0 until 8) set(size - 1 - i, 8, getBit(bits, i), true)
        for (i in 8 until 15) set(8, size - 15 + i, getBit(bits, i), true)
        // dark module
        set(8, size - 8, true, true)
    }

    /** BCH(15,5) format info XOR 0x5412. `eccFormat` L=01,M=00,Q=11,H=10. */
    internal fun formatInfoBits(ecc: QrEcc, mask: Int): Int {
        val data = (ecc.formatBits shl 3) or mask
        var rem = data
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        return ((data shl 10) or rem) xor 0x5412
    }

    /** BCH(18,6) version info. */
    internal fun versionInfoBits(version: Int): Int {
        var rem = version
        repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
        return (version shl 12) or rem
    }

    private fun drawData(modules: BooleanArray, isFunction: BooleanArray, size: Int, codewords: ByteArray) {
        var i = 0
        val totalBits = codewords.size * 8
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                for (j in 0 until 2) {
                    val x = right - j
                    val upward = ((right + 1) and 2) == 0
                    val y = if (upward) size - 1 - vert else vert
                    val idx = y * size + x
                    if (!isFunction[idx]) {
                        val bit = if (i < totalBits) getBit(codewords[i ushr 3].toInt() and 0xFF, 7 - (i and 7)) else false
                        modules[idx] = bit xor maskBit(currentMaskForData, x, y)
                        i++
                    }
                }
            }
            right -= 2
        }
    }

    // mask used during data placement: QR applies mask AFTER placing raw data; we place raw, then applyMask.
    private const val currentMaskForData = -1 // sentinel; maskBit returns false when mask<0

    private fun maskBit(mask: Int, x: Int, y: Int): Boolean {
        if (mask < 0) return false
        return when (mask) {
            0 -> (x + y) % 2 == 0
            1 -> y % 2 == 0
            2 -> x % 3 == 0
            3 -> (x + y) % 3 == 0
            4 -> (x / 3 + y / 2) % 2 == 0
            5 -> (x * y) % 2 + (x * y) % 3 == 0
            6 -> ((x * y) % 2 + (x * y) % 3) % 2 == 0
            7 -> ((x + y) % 2 + (x * y) % 3) % 2 == 0
            else -> false
        }
    }

    private fun applyMask(modules: BooleanArray, isFunction: BooleanArray, size: Int, mask: Int) {
        for (y in 0 until size) for (x in 0 until size) {
            val idx = y * size + x
            if (!isFunction[idx] && maskBit(mask, x, y)) modules[idx] = !modules[idx]
        }
    }

    // ---------- penalty scoring ----------

    private fun penaltyScore(m: BooleanArray, size: Int): Int {
        var result = 0
        // rule 1: runs in rows
        for (y in 0 until size) {
            var runColor = false; var runLen = 0
            for (x in 0 until size) {
                if (m[y * size + x] == runColor) { runLen++; if (runLen == 5) result += N1; else if (runLen > 5) result++ }
                else { runColor = m[y * size + x]; runLen = 1 }
            }
        }
        // rule 1: runs in cols
        for (x in 0 until size) {
            var runColor = false; var runLen = 0
            for (y in 0 until size) {
                if (m[y * size + x] == runColor) { runLen++; if (runLen == 5) result += N1; else if (runLen > 5) result++ }
                else { runColor = m[y * size + x]; runLen = 1 }
            }
        }
        // rule 2: 2x2 blocks
        for (y in 0 until size - 1) for (x in 0 until size - 1) {
            val c = m[y * size + x]
            if (c == m[y * size + x + 1] && c == m[(y + 1) * size + x] && c == m[(y + 1) * size + x + 1]) result += N2
        }
        // rule 3: finder-like patterns 1011101 with 4 light before or after
        for (y in 0 until size) {
            for (x in 0 until size - 6) {
                if (isFinderLike(m, size, x, y, horizontal = true)) result += N3
            }
        }
        for (x in 0 until size) {
            for (y in 0 until size - 6) {
                if (isFinderLike(m, size, x, y, horizontal = false)) result += N3
            }
        }
        // rule 4: dark proportion
        var dark = 0
        for (c in m) if (c) dark++
        val total = size * size
        val k = kotlin.math.abs(dark * 20 - total * 10) / total
        result += k * N4
        return result
    }

    // pattern 1011101 + 0000 before or 0000 after
    private fun isFinderLike(m: BooleanArray, size: Int, x: Int, y: Int, horizontal: Boolean): Boolean {
        fun at(i: Int): Boolean = if (horizontal) m[y * size + x + i] else m[(y + i) * size + x]
        // core 1011101
        if (!(at(0) && !at(1) && at(2) && at(3) && at(4) && !at(5) && at(6))) return false
        // but not both... count 4-run light before/after; simple standard check:
        val before = if (horizontal) (0 until 4).all { x - 1 - it >= 0 && !m[y * size + x - 1 - it] } else
                     (0 until 4).all { y - 1 - it >= 0 && !m[(y - 1 - it) * size + x] }
        val afterCount = if (horizontal) size - (x + 7) else size - (y + 7)
        val after = if (afterCount >= 4) {
            if (horizontal) (0 until 4).all { !m[y * size + x + 7 + it] } else (0 until 4).all { !m[(y + 7 + it) * size + x] }
        } else false
        return before || after
    }

    private const val N1 = 3
    private const val N2 = 3
    private const val N3 = 40
    private const val N4 = 10

    // ---------- GF(2^8) Reed-Solomon ----------

    private val gfExp = IntArray(512)
    private val gfLog = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            gfExp[i] = x
            gfLog[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) gfExp[i] = gfExp[i - 255]
    }

    private fun gfMul(a: Int, b: Int): Int =
        if (a == 0 || b == 0) 0 else gfExp[gfLog[a] + gfLog[b]]

    /** Generator polynomial coefficients (excluding leading 1), Nayuki order. Length = degree. */
    private fun rsGeneratorPoly(degree: Int): IntArray {
        val result = IntArray(degree)
        result[degree - 1] = 1 // start from monomial x^0
        var root = 1
        for (i in 0 until degree) {
            // multiply current product by (x + r^i) == (x - r^i) in GF(2)
            for (j in result.indices) {
                result[j] = gfMul(result[j], root)
                if (j + 1 < result.size) result[j] = result[j] xor result[j + 1]
            }
            root = gfMul(root, 0x02)
        }
        return result
    }

    /** RS remainder of `data` mod generator (shift register). */
    private fun rsRemainder(data: ByteArray, generator: IntArray): ByteArray {
        val result = IntArray(generator.size)
        for (b in data) {
            val factor = ((b.toInt() and 0xFF) xor result[0]) and 0xFF
            for (i in 0 until result.size - 1) result[i] = result[i + 1]
            result[result.size - 1] = 0
            for (i in generator.indices) result[i] = result[i] xor gfMul(generator[i], factor)
        }
        val out = ByteArray(result.size) { result[it].toByte() }
        return out
    }

    // ---------- total modules ----------

    /** Total number of raw modules available for data+EC (ISO formula; Nayuki-compatible). */
    internal fun numRawDataModules(version: Int): Int {
        var result = (16 * version + 128) * version + 64
        if (version >= 2) {
            val numAlign = version / 7 + 2
            result -= (25 * numAlign - 10) * numAlign - 55
            if (version >= 7) result -= 36
        }
        return result
    }

    private fun getBit(v: Int, i: Int): Boolean = ((v ushr i) and 1) != 0

    /**
     * Append-only bit sink backed by a growable `LongArray` (64 bits per word) instead of
     * one boxed [Boolean] object per bit. The emitted bit sequence is identical.
     */
    private class BitSink {
        private var words = LongArray(INITIAL_WORDS)
        private var count = 0
        val size: Int get() = count

        fun append(value: Int, length: Int) {
            ensureCapacity(count + length)
            for (i in length - 1 downTo 0) {
                if (((value ushr i) and 1) != 0) {
                    words[count ushr 6] = words[count ushr 6] or (1L shl (count and 63))
                }
                count++
            }
        }

        private fun ensureCapacity(capacity: Int) {
            if (capacity <= words.size * 64) return
            var newWords = words.size
            while (newWords * 64 < capacity) newWords *= 2
            words = words.copyOf(newWords)
        }

        fun toArray(): BooleanArray = BooleanArray(count) { i ->
            ((words[i ushr 6] ushr (i and 63)) and 1L) != 0L
        }

        private companion object {
            const val INITIAL_WORDS = 16 // 1024 bits
        }
    }
}

/** QR error-correction level. `ordinal4` = RS table order L,M,Q,H; `formatBits` = QR format field. */
enum class QrEcc(internal val ordinal4: Int, internal val formatBits: Int) {
    /** ~7% recovery. */ LOW(0, 0b01),
    /** ~15% recovery. */ MEDIUM(1, 0b00),
    /** ~25% recovery. */ QUARTILE(2, 0b11),
    /** ~30% recovery. */ HIGH(3, 0b10),
}

/** An immutable square QR module matrix. `(x=col, y=row)`, origin top-left, `true`=dark. */
class QrMatrix(val size: Int, private val cells: BooleanArray) {
    init { require(cells.size == size * size) }
    fun isDark(x: Int, y: Int): Boolean = cells[y * size + x]

    /** Render to ASCII for debugging/tests. **Not** a secret; no logging inside this class. */
    fun toAscii(dark: String = "██", light: String = "  "): String {
        val sb = StringBuilder()
        for (y in 0 until size) {
            for (x in 0 until size) sb.append(if (isDark(x, y)) dark else light)
            sb.append('\n')
        }
        return sb.toString()
    }
}


