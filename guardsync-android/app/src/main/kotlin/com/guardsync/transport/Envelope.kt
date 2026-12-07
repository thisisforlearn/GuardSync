package com.guardsync.transport

import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Versioned authenticated-encryption envelope for the GuardSync courier.
 *
 * # Wire layout (exact, big-endian integers)
 * ```
 * MAGIC "GST1" (4) || VERSION (1, = 1) || counter (8) || createdUnix (8)
 *     || nonce (12) || ciphertext || tag (16)
 * ```
 * Cipher: **AES-256-GCM**, JCA `"AES/GCM/NoPadding"`, 32-byte caller-owned key,
 * **96-bit nonce freshly drawn from [SecureRandom] for every message**, 128-bit tag.
 * AAD is `MAGIC || VERSION || counter || createdUnix` (21 bytes, the header minus the
 * nonce), so no header field can be altered without failing authentication, and the
 * nonce is covered by GCM itself. The key is never stored, logged, embedded, or
 * included in any exception message.
 *
 * # Fail-closed contract
 * [seal] rejects a wrong-size key, a plaintext larger than [MAX_PLAINTEXT_BYTES], a
 * negative counter, a counter equal to [Long.MAX_VALUE] (reserved so a sender stream can
 * never be permanently locked), and a negative `createdUnix`. [open] rejects, in this order:
 * wrong-size key, envelope shorter than [MIN_ENVELOPE_BYTES] or longer than
 * [MAX_ENVELOPE_BYTES], wrong magic, unknown version, negative counter/timestamp,
 * `createdUnix` outside `[nowUnix - maxSkewSecs, nowUnix + maxSkewSecs]` (saturating
 * arithmetic), a bad GCM tag (tamper / truncation / wrong key / wrong AAD), and finally
 * a counter the [ReplayGuard] refuses. Authentication happens **before** anything is
 * recorded in the replay guard, so forged envelopes can never burn counters. Plaintext
 * is zeroed before a replay rejection is thrown.
 *
 * # Persistence and ack ordering
 * [open] records the counter in [replayGuard] before returning. If the caller persists
 * that guard, it must persist it only **after** the envelope was acked/deleted;
 * otherwise a crash can leave a recorded counter for an envelope that is redelivered,
 * making it unopenable forever. See [ReplayGuard.checkAndRecordThen] for a
 * transactional check/commit with rollback on failure.
 *
 * # What this does NOT do
 * No key exchange or key storage (caller owns the 32-byte key; see `SecretStore` /
 * `AndroidKeystore` elsewhere in the app), no signing or sender identity (the envelope
 * is opaque; the key identifies the counter stream to the replay guard), no
 * persistence, no logging. Exceptions are deliberately generic: they never echo key,
 * plaintext, nonce, counter, or ciphertext bytes.
 */
object Envelope {

    /** ASCII magic that starts every courier envelope. */
    const val MAGIC = "GST1"

    /** Current envelope format version. Exactly one version is accepted. */
    const val VERSION = 1

    /** AES-256 key length in bytes. */
    const val KEY_LEN = 32

    /** AES-GCM nonce length in bytes (96-bit, the GCM-native size). */
    const val NONCE_LEN = 12

    /** AES-GCM authentication tag length in bytes (128-bit). */
    const val TAG_LEN = 16

    /** Largest plaintext accepted: 1 MiB. Bounds memory and disk use on both ends. */
    const val MAX_PLAINTEXT_BYTES = 1024 * 1024

    /** Fixed header size: magic + version + counter + createdUnix + nonce. */
    const val HEADER_LEN = 4 + 1 + 8 + 8 + NONCE_LEN

    /** Smallest valid envelope (empty plaintext). */
    const val MIN_ENVELOPE_BYTES = HEADER_LEN + TAG_LEN

    /** Largest valid envelope. */
    const val MAX_ENVELOPE_BYTES = HEADER_LEN + MAX_PLAINTEXT_BYTES + TAG_LEN

    private const val MAGIC_LEN = 4
    private const val VERSION_OFFSET = MAGIC_LEN
    private const val COUNTER_OFFSET = VERSION_OFFSET + 1
    private const val CREATED_OFFSET = COUNTER_OFFSET + 8
    private const val NONCE_OFFSET = CREATED_OFFSET + 8
    private const val CIPHERTEXT_OFFSET = HEADER_LEN

    /** AAD covers everything before the nonce. */
    private const val AAD_LEN = NONCE_OFFSET

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_ALGORITHM = "AES"
    private const val TAG_BITS = TAG_LEN * 8

    private val secureRandom = SecureRandom()
    private val magicBytes: ByteArray = MAGIC.toByteArray(Charsets.US_ASCII)

    // -----------------------------------------------------------------------
    // Seal
    // -----------------------------------------------------------------------

    /**
     * Seal [plaintext] under [key] with a fresh random nonce.
     *
     * @param key 32-byte AES-256 key; not modified and never copied into the output.
     * @param plaintext message to protect; at most [MAX_PLAINTEXT_BYTES] (may be empty).
     * @param counter per-sender monotonically increasing message counter,
     *   `0 <= counter < Long.MAX_VALUE`. It is authenticated and enforced by
     *   [ReplayGuard] on the receiving side; `Long.MAX_VALUE` is reserved.
     * @param createdUnix creation time in unix seconds, `>= 0`; authenticated and
     *   skew-checked on the receiving side.
     * @return the complete envelope bytes; safe to hand to [CourierQueue].
     * @throws EnvelopeException.InvalidKey if [key] is not [KEY_LEN] bytes.
     * @throws EnvelopeException.TooLarge if [plaintext] exceeds [MAX_PLAINTEXT_BYTES].
     * @throws EnvelopeException.InvalidArgument for a negative [counter], a [counter] of
     *   `Long.MAX_VALUE`, or a negative [createdUnix].
     * @throws EnvelopeException.Crypto if the platform cipher fails.
     */
    fun seal(key: ByteArray, plaintext: ByteArray, counter: Long, createdUnix: Long): ByteArray {
        requireKey(key)
        if (plaintext.size > MAX_PLAINTEXT_BYTES) throw EnvelopeException.TooLarge()
        // Long.MAX_VALUE is reserved: accepting it would permanently exhaust the stream.
        if (counter < 0L || counter == Long.MAX_VALUE || createdUnix < 0L) {
            throw EnvelopeException.InvalidArgument()
        }

        val aad = aad(counter, createdUnix)
        val nonce = ByteArray(NONCE_LEN).also { secureRandom.nextBytes(it) }
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(TAG_BITS, nonce),
            )
            cipher.updateAAD(aad)
            val sealed = cipher.doFinal(plaintext)
            val out = ByteArray(HEADER_LEN + sealed.size)
            System.arraycopy(aad, 0, out, 0, aad.size)
            System.arraycopy(nonce, 0, out, NONCE_OFFSET, NONCE_LEN)
            System.arraycopy(sealed, 0, out, CIPHERTEXT_OFFSET, sealed.size)
            return out
        } catch (e: Exception) {
            throw EnvelopeException.Crypto()
        } finally {
            Arrays.fill(nonce, 0.toByte())
        }
    }

    // -----------------------------------------------------------------------
    // Open
    // -----------------------------------------------------------------------

    /**
     * Authenticate and open [envelope], enforcing time skew and replay.
     *
     * The [replayGuard] identifies the sender stream by [key] (the guard only keeps a
     * SHA-256 fingerprint, never the key). One key must therefore be used for one
     * direction/counter stream; if both directions share a key, their counters must be
     * coordinated.
     *
     * @param key 32-byte AES-256 key matching the sealing side.
     * @param envelope complete envelope as produced by [seal].
     * @param nowUnix current unix seconds of the receiver,
     *   `0 <= nowUnix < Long.MAX_VALUE` (`Long.MAX_VALUE` is reserved).
     * @param maxSkewSecs allowed absolute difference between [nowUnix] and the sealed
     *   `createdUnix`, `>= 0`.
     * @param replayGuard guard that records accepted counters; stateful and shared.
     * @return the authenticated plaintext; the caller owns and must not log it.
     * @throws EnvelopeException.InvalidKey if [key] is not [KEY_LEN] bytes.
     * @throws EnvelopeException.InvalidArgument for a negative [nowUnix], a [nowUnix] of
     *   `Long.MAX_VALUE`, or a negative [maxSkewSecs].
     * @throws EnvelopeException.Malformed for bad magic or header/length problems.
     * @throws EnvelopeException.UnsupportedVersion for a version other than [VERSION].
     * @throws EnvelopeException.ClockSkew for a timestamp outside the allowed skew.
     * @throws EnvelopeException.Auth for tamper, truncation, wrong key or wrong AAD.
     * @throws EnvelopeException.Replay if the counter is refused by [replayGuard].
     * @throws EnvelopeException.Crypto if the platform cipher fails unexpectedly.
     */
    fun open(
        key: ByteArray,
        envelope: ByteArray,
        nowUnix: Long,
        maxSkewSecs: Long,
        replayGuard: ReplayGuard,
    ): ByteArray {
        requireKey(key)
        if (nowUnix < 0L || nowUnix == Long.MAX_VALUE || maxSkewSecs < 0L) {
            throw EnvelopeException.InvalidArgument()
        }

        if (envelope.size < MIN_ENVELOPE_BYTES || envelope.size > MAX_ENVELOPE_BYTES) {
            throw EnvelopeException.Malformed()
        }
        for (i in magicBytes.indices) {
            if (envelope[i] != magicBytes[i]) throw EnvelopeException.Malformed()
        }
        val version = envelope[VERSION_OFFSET].toInt() and 0xFF
        if (version != VERSION) throw EnvelopeException.UnsupportedVersion()

        val counter = readLong(envelope, COUNTER_OFFSET)
        val createdUnix = readLong(envelope, CREATED_OFFSET)
        if (counter < 0L || createdUnix < 0L) throw EnvelopeException.Malformed()

        // Safe-direction timestamp check with saturating arithmetic (no overflow tricks).
        if (createdUnix > saturatingAdd(nowUnix, maxSkewSecs)) throw EnvelopeException.ClockSkew()
        if (createdUnix < saturatingSubtract(nowUnix, maxSkewSecs)) throw EnvelopeException.ClockSkew()

        val aad = envelope.copyOfRange(0, AAD_LEN)
        val nonce = envelope.copyOfRange(NONCE_OFFSET, CIPHERTEXT_OFFSET)
        val sealed = envelope.copyOfRange(CIPHERTEXT_OFFSET, envelope.size)

        val plaintext = try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(TAG_BITS, nonce),
            )
            cipher.updateAAD(aad)
            cipher.doFinal(sealed)
        } catch (e: javax.crypto.BadPaddingException) {
            throw EnvelopeException.Auth()
        } catch (e: javax.crypto.IllegalBlockSizeException) {
            throw EnvelopeException.Auth()
        } catch (e: EnvelopeException) {
            throw e
        } catch (e: Exception) {
            throw EnvelopeException.Crypto()
        } finally {
            Arrays.fill(nonce, 0.toByte())
        }

        // Authenticated first, recorded second: forged envelopes cannot poison the guard.
        if (!replayGuard.checkAndRecord(key, counter, nowUnix)) {
            Arrays.fill(plaintext, 0.toByte())
            throw EnvelopeException.Replay()
        }
        return plaintext
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /**
     * Cheap structural check used before staging bytes in the courier queue: magic,
     * version and length are valid. It does **not** authenticate anything (that needs
     * the key, see [open]); a `true` result only means "this looks like a sealed
     * envelope", never "this is trustworthy".
     */
    fun looksSealed(envelope: ByteArray): Boolean {
        if (envelope.size < MIN_ENVELOPE_BYTES || envelope.size > MAX_ENVELOPE_BYTES) return false
        for (i in magicBytes.indices) {
            if (envelope[i] != magicBytes[i]) return false
        }
        return (envelope[VERSION_OFFSET].toInt() and 0xFF) == VERSION
    }

    private fun requireKey(key: ByteArray) {
        if (key.size != KEY_LEN) throw EnvelopeException.InvalidKey()
    }

    private fun aad(counter: Long, createdUnix: Long): ByteArray {
        val out = ByteArray(AAD_LEN)
        System.arraycopy(magicBytes, 0, out, 0, magicBytes.size)
        out[VERSION_OFFSET] = VERSION.toByte()
        writeLong(out, COUNTER_OFFSET, counter)
        writeLong(out, CREATED_OFFSET, createdUnix)
        return out
    }

    private fun writeLong(out: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            out[offset + i] = (value ushr (56 - 8 * i)).toByte()
        }
    }

    private fun readLong(src: ByteArray, offset: Int): Long {
        var value = 0L
        for (i in 0 until 8) {
            value = (value shl 8) or (src[offset + i].toLong() and 0xFF)
        }
        return value
    }

    private fun saturatingAdd(a: Long, b: Long): Long {
        val result = a + b
        return if (((a xor result) and (b xor result)) < 0) {
            if (b > 0) Long.MAX_VALUE else Long.MIN_VALUE
        } else {
            result
        }
    }

    /** [b] must be non-negative; saturates at [Long.MIN_VALUE]. */
    private fun saturatingSubtract(a: Long, b: Long): Long =
        if (a < Long.MIN_VALUE + b) Long.MIN_VALUE else a - b
}

/**
 * Failure modes of [Envelope]. Messages are fixed and generic: they never contain key,
 * plaintext, nonce, counter, or ciphertext bytes, so they cannot be used as an oracle.
 */
sealed class EnvelopeException(message: String) : Exception(message) {
    /** Length, magic or header field is invalid. */
    class Malformed : EnvelopeException("malformed envelope")

    /** Envelope version is not [Envelope.VERSION]. */
    class UnsupportedVersion : EnvelopeException("unsupported envelope version")

    /** GCM authentication failed (tamper, truncation, wrong key or wrong AAD). */
    class Auth : EnvelopeException("authentication failed")

    /** Counter was refused by the replay guard (replay, too old, reserved MAX, or capacity). */
    class Replay : EnvelopeException("replay rejected")

    /** Sealed timestamp is outside the allowed clock skew. */
    class ClockSkew : EnvelopeException("timestamp outside allowed skew")

    /** Plaintext exceeds [Envelope.MAX_PLAINTEXT_BYTES]. */
    class TooLarge : EnvelopeException("plaintext too large")

    /** Key is not [Envelope.KEY_LEN] bytes. */
    class InvalidKey : EnvelopeException("invalid key length")

    /** A numeric argument is negative or otherwise out of range. */
    class InvalidArgument : EnvelopeException("invalid argument")

    /** Underlying JCA failure. */
    class Crypto : EnvelopeException("crypto failure")
}
