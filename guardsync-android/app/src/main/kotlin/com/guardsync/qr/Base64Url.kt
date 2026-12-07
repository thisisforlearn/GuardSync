package com.guardsync.qr

/**
 * URL-safe Base64 **without padding** (RFC 4648 §5), implemented in pure Kotlin.
 *
 * Why not `java.util.Base64`? It requires Android API 26+, and this module's `minSdk` is 24.
 * Why not `android.util.Base64`? Keeping this file free of Android framework types lets the
 * QR/pairing core run (and be unit-tested) on a plain JVM. No secrets are logged here.
 */
internal object Base64Url {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val DECODE = IntArray(128) { -1 }

    init {
        for (i in ALPHABET.indices) DECODE[ALPHABET[i].code] = i
    }

    /** Encode bytes to base64url without padding. */
    fun encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 4 + 2) / 3)
        var i = 0
        while (i + 3 <= data.size) {
            val n = ((data[i].toInt() and 0xFF) shl 16) or
                ((data[i + 1].toInt() and 0xFF) shl 8) or
                (data[i + 2].toInt() and 0xFF)
            sb.append(ALPHABET[(n ushr 18) and 63])
                .append(ALPHABET[(n ushr 12) and 63])
                .append(ALPHABET[(n ushr 6) and 63])
                .append(ALPHABET[n and 63])
            i += 3
        }
        when (data.size - i) {
            1 -> {
                val n = (data[i].toInt() and 0xFF) shl 16
                sb.append(ALPHABET[(n ushr 18) and 63]).append(ALPHABET[(n ushr 12) and 63])
            }
            2 -> {
                val n = ((data[i].toInt() and 0xFF) shl 16) or ((data[i + 1].toInt() and 0xFF) shl 8)
                sb.append(ALPHABET[(n ushr 18) and 63])
                    .append(ALPHABET[(n ushr 12) and 63])
                    .append(ALPHABET[(n ushr 6) and 63])
            }
        }
        return sb.toString()
    }

    /**
     * Strictly decode base64url. Rejects padding, non-alphabet chars, and impossible lengths
     * (`len % 4 == 1`). Throws [IllegalArgumentException]; callers map to their own error type.
     */
    fun decode(s: String): ByteArray {
        require(s.length % 4 != 1) { "invalid base64url length" }
        // Exact output size: floor(6n/8) bytes (n%4==1 already rejected). Long math avoids overflow.
        val out = ByteArray((s.length.toLong() * 6L / 8L).toInt())
        var outPos = 0
        var acc = 0
        var bits = 0
        for (c in s) {
            if (c == '=') throw IllegalArgumentException("padding not allowed in base64url-nopad")
            val v = if (c.code < 128) DECODE[c.code] else -1
            if (v < 0) throw IllegalArgumentException("invalid base64url character")
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[outPos++] = ((acc ushr bits) and 0xFF).toByte()
            }
        }
        // leftover bits must be zero padding from a partial group; any nonzero => non-canonical
        if (bits > 0) {
            val leftoverMask = (1 shl bits) - 1
            if ((acc and leftoverMask) != 0) throw IllegalArgumentException("non-canonical base64url trailing bits")
        }
        check(outPos == out.size) { "base64url length accounting" }
        return out
    }
}
