// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import com.guardsync.keystore.GSK1
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Pairing-secret generation and fingerprinting.
 *
 * The secret is [GSK1.PAIRING_SECRET_LENGTH] characters from an unambiguous alphabet (no
 * `0`/`O`, `1`/`I`/`L`) drawn with [SecureRandom]. It is handled as a wipeable [ByteArray],
 * never as a displayed [String]: callers store it through `SecretStore` and show only
 * [fingerprint]. [GSK1.wipe] the array when done; the JVM cannot guarantee full erasure.
 */
object PairingSecret {

    /** Storage name used with `SecretStore`; not itself secret. */
    const val STORE_NAME: String = "pairing_secret"

    /** Generated secret length in characters (ASCII, so bytes equal characters). */
    const val LENGTH: Int = GSK1.PAIRING_SECRET_LENGTH

    /** Human-transcribable alphabet: A-Z without I, L, O plus 2-9. */
    const val ALPHABET: String = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

    private const val HEX = "0123456789abcdef"

    /**
     * Generate [LENGTH] random characters as ASCII bytes.
     *
     * `SecureRandom.nextInt(bound)` uses rejection sampling internally, so the
     * non-power-of-two alphabet size introduces no modulo bias.
     */
    fun generate(random: SecureRandom = SecureRandom()): ByteArray {
        val chars = CharArray(LENGTH)
        for (i in chars.indices) chars[i] = ALPHABET[random.nextInt(ALPHABET.length)]
        return ByteArray(LENGTH) { chars[it].code.toByte() }.also {
            chars.fill('\u0000')
        }
    }

    /**
     * SHA-512 fingerprint of [secret], rendered as lowercase hex in 8-character groups.
     *
     * This is the only representation of the secret that may be shown to the user; the hex is
     * one-way and safe to display and compare.
     */
    fun fingerprint(secret: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-512").digest(secret)
        val hex = StringBuilder(digest.size * 2)
        for (byte in digest) {
            val value = byte.toInt() and 0xFF
            hex.append(HEX[value ushr 4]).append(HEX[value and 0x0F])
        }
        digest.fill(0)
        return hex.toString().chunked(8).joinToString(" ")
    }
}
