package com.guardsync.qr

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256 sealing for pairing payloads.
 *
 * # Construction (honest)
 *  - Cipher: **AES-256-GCM**, JCA transformation `"AES/GCM/NoPadding"`, key [QrPairing.KEY_LEN]=32
 *    bytes, **96-bit (12-byte) random nonce** per message from [SecureRandom], **128-bit**
 *    authentication tag. AAD is bound but not stored. **No padding**; no secrets logged.
 *  - Envelope (before base64url): `version(1) || nonce(12) || ciphertext || tag(16)`.
 *    `version` = [QrPairing.ENVELOPE_VERSION]. Random per-message nonce means a fresh key is not
 *    strictly required for nonce uniqueness; still, a dedicated [PairingKey] is recommended.
 *  - **AAD is composed here**: `ENVELOPE_VERSION(1) || callerAad`. Callers must pass only their
 *    own binding (e.g. `pairingId`) and must **not** prepend the version byte themselves.
 *    Wire-format note: this moves version binding into the sealer. It changes the AAD of direct
 *    [QrSealing] callers (pre-release; no migration required). [QrPairing] previously added the
 *    version itself, so its effective AAD is unchanged (`version || pairingId`).
 *  - Output string: **base64url-no-pad** ([Base64Url]).
 *
 * # Divergence from GuardSync Rust core (not hidden)
 * The Rust `guardsync` core uses **AES-256-GCM-SIV** (nonce-misuse-resistant AEAD) and
 * **Argon2id** KDF, neither of which is available in Android JCA on API 24. This Android layer
 * uses **AES-256-GCM** with a **caller-provided / on-device-generated 32-byte key** (no KDF,
 * no external secrets). Envelope *layout* matches Rust (`version||nonce||ct`) but the AEAD
 * primitive differs; interop with Rust `open_pairing` would require a GCM-SIV provider + matching
 * KDF and is **not** claimed. AES-256 is honored in both.
 *
 * # What this does NOT do
 * No key storage (Android Keystore integration is left to the caller/maintainer; this module
 * touches no shared files). No signing (see GuardSync Rust `SignedPairing`, Ed25519). No logging.
 * No secret ever appears in exceptions.
 */
internal object QrSealing {

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_ALGORITHM = "AES"
    private const val NONCE_LEN = QrPairing.NONCE_LEN
    private const val TAG_BITS = QrPairing.GCM_TAG_LEN
    private const val VERSION_LEN = 1
    private const val TAG_LEN = TAG_BITS / 8
    /** Smallest valid envelope: `version || nonce || tag` with an empty ciphertext. */
    internal const val MIN_ENVELOPE_LEN = VERSION_LEN + NONCE_LEN + TAG_LEN

    private val secureRandom = SecureRandom()

    /** `ENVELOPE_VERSION || callerAad`; the version is always bound, even with an empty caller AAD. */
    private fun versionedAad(aad: ByteArray): ByteArray {
        val out = ByteArray(VERSION_LEN + aad.size)
        out[0] = QrPairing.ENVELOPE_VERSION.toByte()
        System.arraycopy(aad, 0, out, VERSION_LEN, aad.size)
        return out
    }

    /**
     * Seal `plaintext` under `key`. Returns base64url-no-pad envelope. `aad` is bound as
     * `ENVELOPE_VERSION || aad` (see class docs), not stored.
     * Throws [QrPairingException.Crypto] on JCA failure; never logs key/plaintext.
     */
    fun seal(key: PairingKey, plaintext: ByteArray, aad: ByteArray): String =
        Base64Url.encode(sealRaw(key, plaintext, aad))

    /** Raw envelope `version || nonce || ciphertext || tag` (no base64url). */
    internal fun sealRaw(key: PairingKey, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val nonce = ByteArray(NONCE_LEN).also { secureRandom.nextBytes(it) }
        val keyCopy = key.keyBytesCopy()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyCopy, KEY_ALGORITHM), GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(versionedAad(aad))
            val ct = cipher.doFinal(plaintext)
            val env = ByteArray(VERSION_LEN + NONCE_LEN + ct.size)
            env[0] = QrPairing.ENVELOPE_VERSION.toByte()
            System.arraycopy(nonce, 0, env, VERSION_LEN, NONCE_LEN)
            System.arraycopy(ct, 0, env, VERSION_LEN + NONCE_LEN, ct.size)
            return env
        } catch (e: QrPairingException) {
            throw e
        } catch (e: Exception) {
            throw QrPairingException.Crypto(e.javaClass.simpleName)
        } finally {
            java.util.Arrays.fill(keyCopy, 0.toByte())
            java.util.Arrays.fill(nonce, 0.toByte())
        }
    }

    /**
     * Open a base64url-no-pad envelope. Fail-closed: length caps, version check, GCM auth with
     * AAD `ENVELOPE_VERSION || aad`. `maxBytes` bounds the returned **plaintext** size (DoS),
     * while the envelope itself is bounded by [QrPairing.MAX_SEALED_BYTES].
     * Returns plaintext; **caller must not log it**.
     */
    fun open(key: PairingKey, sealedB64: String, aad: ByteArray, maxBytes: Int): ByteArray {
        if (sealedB64.isEmpty() || sealedB64.length > QrPairing.MAX_SEALED_B64_LEN)
            throw QrPairingException.Malformed("sealed length")
        val env = try { Base64Url.decode(sealedB64) } catch (e: IllegalArgumentException) {
            throw QrPairingException.Malformed("base64url")
        }
        return openRaw(key, env, aad, maxBytes)
    }

    /** Open an already-decoded envelope; same fail-closed checks as [open]. */
    internal fun openRaw(key: PairingKey, env: ByteArray, aad: ByteArray, maxBytes: Int): ByteArray {
        if (env.size < MIN_ENVELOPE_LEN) throw QrPairingException.Malformed("envelope too short")
        if (env.size > QrPairing.MAX_SEALED_BYTES || env.size > maxBytes + MIN_ENVELOPE_LEN)
            throw QrPairingException.Malformed("envelope too large")
        if ((env[0].toInt() and 0xFF) != QrPairing.ENVELOPE_VERSION)
            throw QrPairingException.UnsupportedVersion(env[0].toInt() and 0xFF)
        val nonce = env.copyOfRange(VERSION_LEN, VERSION_LEN + NONCE_LEN)
        val ct = env.copyOfRange(VERSION_LEN + NONCE_LEN, env.size)
        val keyCopy = key.keyBytesCopy()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyCopy, KEY_ALGORITHM), GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(versionedAad(aad))
            return cipher.doFinal(ct)
        } catch (e: javax.crypto.AEADBadTagException) {
            throw QrPairingException.Auth()
        } catch (e: javax.crypto.BadPaddingException) {
            throw QrPairingException.Auth()
        } catch (e: QrPairingException) {
            throw e
        } catch (e: Exception) {
            throw QrPairingException.Crypto(e.javaClass.simpleName)
        } finally {
            java.util.Arrays.fill(keyCopy, 0.toByte())
            java.util.Arrays.fill(nonce, 0.toByte())
        }
    }
}
