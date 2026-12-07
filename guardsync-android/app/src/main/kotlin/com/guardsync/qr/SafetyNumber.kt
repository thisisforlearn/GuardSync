package com.guardsync.qr

import java.security.MessageDigest

/**
 * Safety number / fingerprint for anti-MITM verification.
 *
 * Byte-for-byte port of GuardSync's `src/safety.rs` (Rust core):
 *  - 32-byte identity public keys, both ends, **order-independent** (sorted unsigned-lexicographic);
 *  - SHA-512; domain separation `"guardsync-safety"`;
 *  - counter appended big-endian u32; 4-byte chunks read big-endian;
 *  - **rejection sampling** of u32 words `< REJECT` (4_000_000_000) to avoid modulo bias;
 *  - `v % 10` digit; [SAFETY_DIGITS]=60 digits; rendered in groups of [GROUP]=5 separated by a
 *    single space.
 *
 * The result is a **non-secret** human-comparable string; both parties display it and compare
 * out-of-band. It is stable and symmetric: `safetyNumber(a,b) == safetyNumber(b,a)`.
 */
object SafetyNumber {

    /** Identity public key length in bytes. */
    const val IDENTITY_LEN = 32

    /** Length of the printable safety number in digits. */
    const val SAFETY_DIGITS = 60

    /** Group size. */
    const val GROUP = 5

    /** Reject u32 words `>= REJECT` to keep digit mapping unbiased. */
    const val REJECT = 4_000_000_000L

    private val DOMAIN = "guardsync-safety".toByteArray(Charsets.US_ASCII)

    /**
     * Compute a stable safety number for a pair of 32-byte identity public keys.
     * @throws IllegalArgumentException if either key is not exactly [IDENTITY_LEN] bytes.
     */
    fun safetyNumber(a: ByteArray, b: ByteArray): String {
        require(a.size == IDENTITY_LEN && b.size == IDENTITY_LEN) {
            "identity keys must be $IDENTITY_LEN bytes"
        }
        val (lo, hi) = if (compareUnsigned(a, b) <= 0) a to b else b to a

        val digits = StringBuilder(SAFETY_DIGITS + SAFETY_DIGITS / GROUP)
        var counter = 0
        while (digits.length < SAFETY_DIGITS) {
            val h = sha512(DOMAIN + lo + hi + u32be(counter))
            var off = 0
            while (off + 4 <= h.size && digits.length < SAFETY_DIGITS) {
                val v = u32be(h, off).toLong() and 0xFFFFFFFFL
                if (v < REJECT) digits.append(('0' + (v % 10).toInt()))
                off += 4
            }
            counter++
        }

        val out = StringBuilder(SAFETY_DIGITS + SAFETY_DIGITS / GROUP - 1)
        for (idx in 0 until digits.length) {
            if (idx % GROUP == 0 && idx != 0) out.append(' ')
            out.append(digits[idx])
        }
        return out.toString()
    }

    /** Unsigned lexicographic byte comparison; `<0`,`0`,`>0`. (Java `Arrays.compareUnsigned` is API 29+.) */
    fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return a.size - b.size
    }

    internal fun sha512(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(data)

    private fun u32be(v: Int): ByteArray = byteArrayOf(
        (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte(),
    )

    private fun u32be(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
            ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or
            (b[off + 3].toInt() and 0xFF)

    private operator fun ByteArray.plus(other: ByteArray): ByteArray {
        val out = ByteArray(size + other.size)
        System.arraycopy(this, 0, out, 0, size)
        System.arraycopy(other, 0, out, size, other.size)
        return out
    }
}
