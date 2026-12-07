package com.guardsync.qr

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.InvalidKeyException
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * GuardSync QR pairing — self-contained, no external secrets, no network, no logging.
 *
 * # What this is
 * A **user-initiated, offline QR pairing** layer. One device renders a QR code; the other scans
 * it. The QR payload is a **pairing payload sealed with AES-256** ([QrSealing]) before it is ever
 * shown as a QR code; nothing secret is written to disk, sent to any server, or logged.
 *
 * # No external secrets
 *  - **No secret material is embedded** in source, resources, assets, or the QR payload schema.
 *  - The AES-256 key ([PairingKey]) is **generated on-device** with [SecureRandom]
 *    ([PairingKey.generate]) or **supplied by the caller** at runtime; this class never reads
 *    secrets from files/env, never persists them, never logs them, and never transmits them.
 *  - The AES-256 key is **not** part of the sealed payload and **not** part of the QR text.
 *    v1 leaves sharing to the caller (e.g. a second out-of-band channel). v2 derives the key
 *    from a user-typed passphrase via PBKDF2-HMAC-SHA256, which is what makes cross-device
 *    pairing possible; the passphrase is never stored, logged, or embedded in the QR.
 *  - No secret ever appears in `toString`, exceptions, or log output. There is no `Log`/`println`.
 *
 * # What is inside the sealed payload ([QrPairingPayload])
 * Non-secret routing/identity facts: protocol version, device id, device name, 32-byte identity
 * **public** key, 32-byte ephemeral **public** key, creation/expiry times, random nonce, counter.
 * Confidentiality + integrity come from AES-256-GCM sealing; peer authentication is provided by
 * the [SafetyNumber] (compare out-of-band) and, in the full GuardSync stack, Ed25519 signing in
 * the Rust core. **This scaffolding performs no signing and does not claim to.**
 *
 * # Honesty notes (matches GuardSync `src/pairing.rs`, with explicit divergences)
 *  - Rust `pairing_secret` inside `PairingPayload`: **not carried here** (caller-owned key model).
 *  - Rust `syncthing_api_key_b64`: **not carried here** (no local-control secret in a QR payload).
 *  - Rust AES-256-**GCM-SIV**: Android JCA (API 24) has no GCM-SIV; this layer uses
 *    **AES-256-GCM**. See [QrSealing]. Not falsely claimed as GCM-SIV.
 *  - Rust KDF Argon2id: not on Android JCA. v1 uses a random 32-byte key directly; v2 uses
 *    PBKDF2-HMAC-SHA256 ([PBKDF2_ITERATIONS] iterations, implemented over `Mac` so it is
 *    deterministic across API levels) - not Argon2id.
 *  - Safety number: **exact port** of Rust `safety_number`. Pairing id: **exact port** of Rust
 *    `pairing_id`. See [SafetyNumber], [pairingId].
 *  - Rotation: [ROTATION_PERIOD_SECS] = 183 days (matches Rust `ROTATION_PERIOD_SECS`).
 *
 * # What the AEAD does and does not prove
 *  - AES-256-GCM proves **key possession** and integrity: whoever produced the QR knew the
 *    [PairingKey], and the ciphertext/AAD were not modified. It proves nothing about *who*
 *    holds that key.
 *  - [QrPairingPayload.identityPublicB64] is an **unsigned claim** made by the sealer, not
 *    proof that anyone controls the matching private key. Anyone who knows the pairing key can
 *    put any 32-byte public key in that field.
 *  - The [SafetyNumber] is only meaningful if the two humans compare it **out-of-band**
 *    (e.g. read it aloud over a call). Comparing it inside the same app session that received
 *    the payload adds no authentication.
 *  - The Rust core's `SignedPairing` (Ed25519) does **not** apply here: this Android layer
 *    performs no signing and must not be treated as if it did.
 *
 * All time checks are safe-direction: a payload `createdUnix` more than
 * [MAX_FUTURE_SKEW_SECS] in the future is rejected (bounded clock skew); expiry is
 * inclusive-exclusive per Rust (`now >= expiresUnix` rejected); saturating math.
 */
object QrPairing {

    /** Pairing payload protocol version. */
    const val PAIRING_VERSION = 1

    /** AES-256 key length in bytes. */
    const val KEY_LEN = 32

    /** GCM nonce length in bytes. */
    const val NONCE_LEN = 12

    /** GCM authentication tag length in bits. */
    const val GCM_TAG_LEN = 128

    /** AEAD envelope version byte (matches GuardSync `ENVELOPE_VERSION`). */
    const val ENVELOPE_VERSION = 1

    /** PBKDF2 salt length in bytes for v2 passphrase sealing. */
    const val SALT_LEN = 16

    /** PBKDF2-HMAC-SHA256 iteration count for v2 passphrase sealing. */
    const val PBKDF2_ITERATIONS = 210_000

    /** Min passphrase length in UTF-16 chars accepted by v2 (PBKDF2 cannot fix a weak passphrase). */
    const val MIN_PASSPHRASE_CHARS = 8

    /** Max passphrase length in UTF-16 chars accepted by v2 (DoS bound). */
    const val MAX_PASSPHRASE_CHARS = 1024

    /** Max tolerated future clock skew for `createdUnix`, in seconds (see [QrPairingPayload.validate]). */
    const val MAX_FUTURE_SKEW_SECS = 300L

    /** Replay/uniqueness nonce length in bytes. */
    const val PAYLOAD_NONCE_LEN = 32

    /** 32-byte identity / ephemeral public key length. */
    const val PUBKEY_LEN = 32

    /** Fixed 183-day rotation period (approximation of 6 months; matches Rust). */
    const val ROTATION_PERIOD_SECS = 60L * 60L * 24L * 183L

    /** Default lifetime applied to [QrPairingPayload.expiresUnix] = created + this. */
    const val DEFAULT_EXPIRY_SECS = ROTATION_PERIOD_SECS

    /** QR URI scheme prefix for sealed pairing payloads. */
    const val QR_SCHEME = "guardsync-pair"

    /** Full v1 QR text prefix: `guardsync-pair:v1:` (random-key sealing). */
    const val QR_PREFIX = "guardsync-pair:v1:"

    /** Full v2 QR text prefix: `guardsync-pair:v2:` (passphrase sealing). */
    const val QR_PREFIX_V2 = "guardsync-pair:v2:"

    /**
     * Max **base64url characters** in a sealed envelope string (encoded transport text).
     * DoS bound; matches Rust `MAX_SEALED_B64_LEN`.
     */
    const val MAX_SEALED_B64_LEN = 64 * 1024

    /**
     * Max bytes of a **decoded sealed envelope** (`version || nonce || ciphertext || tag`).
     * Used by [QrSealing] for the envelope and by [b64d] for its decoded-output cap.
     * DoS bound; matches Rust `MAX_SEALED_BYTES`.
     */
    const val MAX_SEALED_BYTES = 32 * 1024

    /**
     * Max bytes of **plaintext payload** (the JSON inside an envelope). The envelope adds
     * `1 + [NONCE_LEN] + [GCM_TAG_LEN]/8` bytes of overhead, so this is smaller than
     * [MAX_SEALED_BYTES]. Used by [openSealed] as the plaintext cap.
     */
    const val MAX_PAYLOAD_BYTES = MAX_SEALED_BYTES - (1 + NONCE_LEN + GCM_TAG_LEN / 8)

    /** Max device name length (DoS bound). */
    const val MAX_DEVICE_NAME_LEN = 256

    /** Max device id length (DoS bound). */
    const val MAX_DEVICE_ID_LEN = 256

    /** Max opened payloads remembered by the in-memory replay seen-set (LRU bound). */
    const val MAX_REPLAY_ENTRIES = 256

    /** Domain separator for [pairingId]. */
    private val PID_DOMAIN = "guardsync-pid".toByteArray(Charsets.US_ASCII)

    private val random = SecureRandom()

    /** Process-wide replay seen-set used by [openSealed]; see [QrReplayCache]. */
    private val replayCache = QrReplayCache(MAX_REPLAY_ENTRIES)

    // ---------- key ----------

    /** Generate a fresh AES-256 [PairingKey] from the OS CSPRNG. Not stored; caller owns lifetime. */
    fun generatePairingKey(): PairingKey = PairingKey.generate()

    // ---------- payload construction ----------

    /**
     * Build a [QrPairingPayload]. `identityPublic`/`ephemeralPublic` must be [PUBKEY_LEN] bytes
     * (public keys only — never pass secret key material). A fresh random [PAYLOAD_NONCE_LEN]-byte
     * nonce is added; `createdUnix` defaults to now; `expiresUnix = created + expirySecs`;
     * `counter` must be non-negative (same rule [QrPairingPayload.validate] enforces).
     */
    fun newPayload(
        deviceId: String,
        deviceName: String,
        identityPublic: ByteArray,
        ephemeralPublic: ByteArray,
        createdUnix: Long = nowUnix(),
        expirySecs: Long = DEFAULT_EXPIRY_SECS,
        counter: Long = 0L,
    ): QrPairingPayload {
        require(deviceId.isNotEmpty() && deviceId.length <= MAX_DEVICE_ID_LEN) { "deviceId length" }
        require(deviceName.length <= MAX_DEVICE_NAME_LEN) { "deviceName too long" }
        // The JSON parser rejects lone surrogates; never accept a name that would silently
        // change (UTF-8 encoder replacement) between sealing and opening.
        require(MiniJson.isWellFormedUtf16(deviceId)) { "deviceId must be well-formed UTF-16" }
        require(MiniJson.isWellFormedUtf16(deviceName)) { "deviceName must be well-formed UTF-16" }
        require(identityPublic.size == PUBKEY_LEN) { "identityPublic must be $PUBKEY_LEN bytes" }
        require(ephemeralPublic.size == PUBKEY_LEN) { "ephemeralPublic must be $PUBKEY_LEN bytes" }
        require(expirySecs >= 0) { "expirySecs must be non-negative" }
        require(counter >= 0) { "counter must be non-negative" }
        val nonce = ByteArray(PAYLOAD_NONCE_LEN).also { random.nextBytes(it) }
        val expires = saturatingAdd(createdUnix, expirySecs)
        return QrPairingPayload(
            version = PAIRING_VERSION,
            deviceId = deviceId,
            deviceName = deviceName,
            identityPublicB64 = Base64Url.encode(identityPublic),
            ephemeralPublicB64 = Base64Url.encode(ephemeralPublic),
            createdUnix = createdUnix,
            expiresUnix = expires,
            nonceB64 = Base64Url.encode(nonce),
            counter = counter,
        )
    }

    // ---------- seal / open (AES-256) ----------

    /**
     * Seal [payload] with AES-256 ([QrSealing]) and return QR text `guardsync-pair:v1:<b64url>`.
     *
     * @param key AES-256 key; caller-owned; **not** embedded in output.
     * @param pairingId additional authenticated data binding (e.g. [pairingId]); `null` = none.
     */
    fun sealToQr(payload: QrPairingPayload, key: PairingKey, pairingId: ByteArray? = null): String {
        val pid = snapshotPairingId(pairingId)
        val json = payload.toCanonicalJson().toByteArray(Charsets.UTF_8)
        val sealed = QrSealing.seal(key, json, aad(pid))
        return QR_PREFIX + sealed
    }

    /** Render QR text as a [QrMatrix] (pure Kotlin QR generator; no external secrets). */
    fun renderQr(qrText: String, ecc: QrEcc = QrEcc.MEDIUM): QrMatrix =
        QrEncoder.encode(qrText, ecc)

    /** Seal + render in one step. */
    fun payloadToQr(payload: QrPairingPayload, key: PairingKey, pairingId: ByteArray? = null, ecc: QrEcc = QrEcc.MEDIUM): QrMatrix =
        renderQr(sealToQr(payload, key, pairingId), ecc)

    /**
     * Reverse [sealToQr]: validate envelope + QR prefix, AES-256-GCM open, strict UTF-8 decode,
     * strict-parse JSON, verify protocol version + canonical fields + time bounds, then record
     * the payload for replay detection. **Fail-closed**: any problem throws [QrPairingException];
     * nothing partial is returned.
     *
     * Replay protection: after successful authentication and validation, `(pairingId, nonceB64)`
     * is recorded in a bounded in-memory seen-set ([MAX_REPLAY_ENTRIES]). Entries expire at
     * `min(expiresUnix, createdUnix + ROTATION_PERIOD_SECS)` - the same bound at which
     * [QrPairingPayload.validate] stops accepting the payload - and are evicted LRU once the
     * capacity is reached. A second open of the same payload throws [QrPairingException.Replay].
     * The set is **per-process only and not persisted**: it is lost on restart, and eviction at
     * capacity can re-arm an old nonce. Callers that need durable replay protection must persist
     * the seen nonces themselves. [clearReplayState] drops it (tests / fresh pairing session).
     *
     * `counter` is **not** enforced as monotonic: the nonce is the uniqueness source, `counter`
     * is informational and defaults to 0, and this layer keeps no sender-side counter state
     * (enforcing `counter > highest` would reject legitimate fresh QRs).
     *
     * Durability: [openSealed] alone is **not durable** - the replay set is in-memory and lost on
     * restart. A caller that needs cross-restart protection can persist a non-secret
     * [QrReplaySnapshot] from [snapshotReplayState] and restore it with [seedReplayState] before
     * opening QRs. A missing/stale snapshot re-arms old payloads; protect the stored snapshot's
     * integrity if that matters.
     *
     * @param qrText raw scanned QR string (surrounding whitespace allowed).
     * @param key AES-256 key; caller-owned; **not** logged.
     * @param pairingId same AAD passed to [sealToQr]; `null` = none. Snapshotted once for both
     *   the AEAD binding and the replay key.
     * @param nowUnix current unix seconds (defaults to system clock).
     * @param maxAgeSecs optional maximum age since [QrPairingPayload.createdUnix]; `null` = no
     *   extra check. A `createdUnix` more than [MAX_FUTURE_SKEW_SECS] in the future is rejected
     *   by [QrPairingPayload.validate] as clock skew.
     */
    fun openSealed(
        qrText: String,
        key: PairingKey,
        pairingId: ByteArray? = null,
        nowUnix: Long = nowUnix(),
        maxAgeSecs: Long? = null,
    ): QrPairingPayload {
        // One defensive snapshot: the same bytes must bind the AEAD and key the replay set,
        // even if the caller mutates its array concurrently.
        val pid = snapshotPairingId(pairingId)
        if (maxAgeSecs != null) require(maxAgeSecs >= 0) { "maxAgeSecs must be non-negative" }
        val b64 = sealedBody(qrText, QR_PREFIX)
        val plaintext = QrSealing.open(key, b64, aad(pid), MAX_PAYLOAD_BYTES)
        return finishOpen(plaintext, pid, nowUnix, maxAgeSecs)
    }

    // ---------- seal / open with passphrase (v2) ----------

    /**
     * Seal [payload] with a key derived from [passphrase] and return
     * `guardsync-pair:v2:<b64url(salt || envelope)>`.
     *
     * A fresh 16-byte salt is drawn per call. The key is
     * `PBKDF2-HMAC-SHA256(passphrase UTF-8, salt, [PBKDF2_ITERATIONS], 256 bits)`; the envelope is
     * exactly [QrSealing]'s raw `version || nonce || ciphertext || tag`. AAD is the envelope
     * version (prepended by [QrSealing]) plus [pairingId]. This is what makes pairing possible
     * across devices: both sides type the same passphrase.
     *
     * [passphrase] must be [MIN_PASSPHRASE_CHARS]..[MAX_PASSPHRASE_CHARS] UTF-16 chars. The
     * caller owns and should wipe it; this function does not. PBKDF2 slows guessing but cannot
     * compensate for a weak passphrase - the UI should encourage a strong one.
     *
     * Wiping is best-effort: the derived key is [PairingKey.wipe]d after use and the PBKDF2
     * `U`/`T` PRF buffers plus the UTF-8 passphrase bytes are wiped in `finally`, but the [Mac]
     * provider's internal key schedule and the caller's `CharArray` may retain copies that this
     * code cannot reach.
     *
     * @throws IllegalArgumentException for an empty/oversized passphrase or bad payload fields.
     * @throws QrPairingException.Crypto if `HmacSHA256` is unavailable.
     */
    fun sealToQrWithPassphrase(
        payload: QrPairingPayload,
        passphrase: CharArray,
        pairingId: ByteArray? = null,
    ): String {
        requirePassphrase(passphrase)
        val pid = snapshotPairingId(pairingId)
        val salt = ByteArray(SALT_LEN).also { random.nextBytes(it) }
        val key = deriveKey(passphrase, salt)
        try {
            val json = payload.toCanonicalJson().toByteArray(Charsets.UTF_8)
            val envelope = QrSealing.sealRaw(key, json, aad(pid))
            val body = ByteArray(salt.size + envelope.size)
            System.arraycopy(salt, 0, body, 0, salt.size)
            System.arraycopy(envelope, 0, body, salt.size, envelope.size)
            return QR_PREFIX_V2 + Base64Url.encode(body)
        } finally {
            key.wipe()
        }
    }

    /**
     * Reverse [sealToQrWithPassphrase]. Splits the salt, derives the key with PBKDF2, opens the
     * envelope, then applies exactly the same validation, optional `maxAgeSecs`, and replay
     * recording as [openSealed]. Wrong passphrase or tampered salt/ciphertext fails GCM
     * authentication.
     *
     * Bounds are the same as v1: [MAX_SEALED_B64_LEN] encoded chars and [MAX_SEALED_BYTES]
     * decoded bytes for the whole `salt || envelope` body.
     *
     * @param passphrase [MIN_PASSPHRASE_CHARS]..[MAX_PASSPHRASE_CHARS] UTF-16 chars; caller-owned
     *   (not wiped). PBKDF2 cannot compensate for a weak passphrase.
     * @throws IllegalArgumentException for an empty/oversized passphrase.
     */
    fun openSealedWithPassphrase(
        qrText: String,
        passphrase: CharArray,
        pairingId: ByteArray? = null,
        nowUnix: Long = nowUnix(),
        maxAgeSecs: Long? = null,
    ): QrPairingPayload {
        requirePassphrase(passphrase)
        if (maxAgeSecs != null) require(maxAgeSecs >= 0) { "maxAgeSecs must be non-negative" }
        val pid = snapshotPairingId(pairingId)
        val body = b64d(sealedBody(qrText, QR_PREFIX_V2))
        if (body.size < SALT_LEN + QrSealing.MIN_ENVELOPE_LEN)
            throw QrPairingException.Malformed("v2 body too short")
        val salt = body.copyOfRange(0, SALT_LEN)
        val envelope = body.copyOfRange(SALT_LEN, body.size)
        // Cheap public check before the expensive KDF; the version byte is also AAD-bound.
        val envelopeVersion = envelope[0].toInt() and 0xFF
        if (envelopeVersion != ENVELOPE_VERSION)
            throw QrPairingException.UnsupportedVersion(envelopeVersion)
        val key = deriveKey(passphrase, salt)
        try {
            return finishOpen(QrSealing.openRaw(key, envelope, aad(pid), MAX_PAYLOAD_BYTES), pid, nowUnix, maxAgeSecs)
        } finally {
            key.wipe()
        }
    }

    /**
     * Removes one recorded replay entry `(pairingId, nonceB64)`, e.g. after the user cancels
     * confirmation. Returns `true` iff it was present and removed. Other entries are untouched.
     */
    fun discardReplayEntry(nonceB64: String, pairingId: ByteArray? = null): Boolean =
        replayCache.discard(snapshotPairingId(pairingId), nonceB64)

    /** PBKDF2-HMAC-SHA256 -> 256-bit [PairingKey] with a fixed, provider-independent KDF. */
    private fun deriveKey(passphrase: CharArray, salt: ByteArray): PairingKey {
        if (salt.size != SALT_LEN) throw QrPairingException.Malformed("salt length")
        val derived = pbkdf2HmacSha256(passphrase, salt, PBKDF2_ITERATIONS, KEY_LEN)
        try {
            return PairingKey.fromBytes(derived)
        } finally {
            java.util.Arrays.fill(derived, 0.toByte())
        }
    }

    /**
     * PBKDF2-HMAC-SHA256 (RFC 8018) implemented with [Mac] `HmacSHA256` (available since API 1),
     * so every device derives the same key regardless of `SecretKeyFactory` provider support.
     * `dkLen` may span multiple SHA-256 blocks.
     *
     * The passphrase is encoded as UTF-8 with malformed input reported, and the UTF-8 bytes,
     * `U`/`T` PRF buffers and the salt block are wiped best-effort. The [Mac] provider's internal
     * key schedule cannot be reached and is left to GC.
     */
    internal fun pbkdf2HmacSha256(
        passphrase: CharArray,
        salt: ByteArray,
        iterations: Int,
        dkLen: Int,
    ): ByteArray {
        require(iterations > 0) { "iterations must be positive" }
        require(dkLen > 0) { "dkLen must be positive" }
        val password = encodePassphraseUtf8(passphrase)
        val hLen = 32 // SHA-256 output
        val blocks = (dkLen + hLen - 1) / hLen
        val out = ByteArray(dkLen)
        val u = ByteArray(hLen)
        val t = ByteArray(hLen)
        val saltBlock = ByteArray(salt.size + 4)
        try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(password, "HmacSHA256"))
            System.arraycopy(salt, 0, saltBlock, 0, salt.size)
            var outPos = 0
            for (block in 1..blocks) {
                // U1 = PRF(P, S || INT_32_BE(block))
                saltBlock[salt.size] = (block ushr 24).toByte()
                saltBlock[salt.size + 1] = (block ushr 16).toByte()
                saltBlock[salt.size + 2] = (block ushr 8).toByte()
                saltBlock[salt.size + 3] = block.toByte()
                mac.update(saltBlock)
                mac.doFinal(u, 0)
                System.arraycopy(u, 0, t, 0, hLen)
                // U2..Uc, T = U1 xor U2 xor ... xor Uc
                for (iteration in 2..iterations) {
                    mac.update(u)
                    mac.doFinal(u, 0)
                    for (j in 0 until hLen) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
                val n = minOf(hLen, dkLen - outPos)
                System.arraycopy(t, 0, out, outPos, n)
                outPos += n
            }
            return out
        } catch (e: NoSuchAlgorithmException) {
            throw QrPairingException.Crypto("HmacSHA256 unavailable")
        } catch (e: InvalidKeyException) {
            throw QrPairingException.Crypto("HMAC init failed")
        } finally {
            java.util.Arrays.fill(password, 0.toByte())
            java.util.Arrays.fill(u, 0.toByte())
            java.util.Arrays.fill(t, 0.toByte())
            java.util.Arrays.fill(saltBlock, 0.toByte())
        }
    }

    /** UTF-8 encode a passphrase without creating a String copy; rejects malformed UTF-16. */
    private fun encodePassphraseUtf8(passphrase: CharArray): ByteArray {
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val buf = try {
            encoder.encode(CharBuffer.wrap(passphrase))
        } catch (e: CharacterCodingException) {
            throw QrPairingException.Malformed("passphrase is not valid UTF-16")
        }
        val bytes = ByteArray(buf.remaining())
        buf.get(bytes)
        if (buf.hasArray()) java.util.Arrays.fill(buf.array(), 0.toByte())
        return bytes
    }

    private fun requirePassphrase(passphrase: CharArray) {
        require(passphrase.size >= MIN_PASSPHRASE_CHARS) {
            "passphrase too short (min $MIN_PASSPHRASE_CHARS chars)"
        }
        require(passphrase.size <= MAX_PASSPHRASE_CHARS) {
            "passphrase too long (max $MAX_PASSPHRASE_CHARS chars)"
        }
    }

    /** Index-only trim (no unbounded copy), prefix check, then a bounded substring. */
    private fun sealedBody(qrText: String, prefix: String): String {
        var start = 0
        var end = qrText.length
        while (start < end && qrText[start].isWhitespace()) start++
        while (end > start && qrText[end - 1].isWhitespace()) end--
        if (end - start < prefix.length || !qrText.startsWith(prefix, start))
            throw QrPairingException.Malformed("missing '$prefix' prefix")
        val b64Start = start + prefix.length
        val b64Len = end - b64Start
        if (b64Len <= 0 || b64Len > MAX_SEALED_B64_LEN) throw QrPairingException.Malformed("sealed length")
        return qrText.substring(b64Start, end)
    }

    /** Shared post-open path: strict parse, validate, optional max age, then replay record. */
    private fun finishOpen(
        plaintext: ByteArray,
        pid: ByteArray?,
        nowUnix: Long,
        maxAgeSecs: Long?,
    ): QrPairingPayload {
        val payload = QrPairingPayload.fromJson(decodeUtf8Strict(plaintext))
        payload.validate(nowUnix)
        if (maxAgeSecs != null && nowUnix > saturatingAdd(payload.createdUnix, maxAgeSecs))
            throw QrPairingException.Expired("older than maxAgeSecs")
        if (!replayCache.record(pid, payload.nonceB64, nowUnix, replayExpiryUnix(payload)))
            throw QrPairingException.Replay()
        return payload
    }

    /** Replay entry lifetime: the payload is invalid after the rotation bound too. */
    internal fun replayExpiryUnix(payload: QrPairingPayload): Long =
        minOf(payload.expiresUnix, saturatingAdd(payload.createdUnix, ROTATION_PERIOD_SECS))

    /** One defensive copy of caller AAD; used for both AEAD binding and the replay key. */
    internal fun snapshotPairingId(pairingId: ByteArray?): ByteArray? = pairingId?.copyOf()

    /**
     * Full reset of the in-memory replay state used by [openSealed]: drops the seen entries
     * **and** the monotonic clock high-water mark. Intended for tests and for an explicit
     * "start a fresh pairing session" action; this state is never persisted. A full reset
     * deliberately re-arms everything, so do not call it in the middle of a live pairing.
     */
    fun clearReplayState() = replayCache.clear()

    /**
     * Non-secret snapshot of the replay state for durable persistence across restarts.
     * Store it atomically; a missing or stale snapshot re-arms old payloads. The snapshot
     * contains no key material.
     */
    fun snapshotReplayState(): QrReplaySnapshot = replayCache.snapshot()

    /**
     * Restores replay state saved by [snapshotReplayState]. Call it before opening QRs after a
     * restart. Malformed entries and a `highWaterUnix` outside
     * `[0, nowUnix + MAX_FUTURE_SKEW_SECS]` are rejected with [IllegalArgumentException] (never
     * clamped); entries already expired under the persisted high-water mark are skipped.
     *
     * **Protect the stored snapshot's integrity**: it is non-secret, but tampering can suppress
     * pairings or re-arm replays. Persisting and trusting it is the caller's responsibility.
     *
     * @param nowUnix current unix seconds (defaults to system clock), used to advance the
     *   monotonic high-water mark.
     */
    fun seedReplayState(snapshot: QrReplaySnapshot, nowUnix: Long = nowUnix()) =
        replayCache.seed(snapshot, nowUnix)

    // ---------- safety number ----------

    /**
     * Safety number for two 32-byte identity public keys. Exact port of GuardSync Rust
     * `safety_number`. Order-independent. **Non-secret**; compare out-of-band.
     */
    fun safetyNumber(aIdentityPublic: ByteArray, bIdentityPublic: ByteArray): String =
        SafetyNumber.safetyNumber(aIdentityPublic, bIdentityPublic)

    /** Safety number from the b64url identity keys inside two (already-opened) payloads. */
    fun safetyNumber(a: QrPairingPayload, b: QrPairingPayload): String =
        SafetyNumber.safetyNumber(a.identityPublic(), b.identityPublic())

    // ---------- pairing id ----------

    /**
     * Stable pairing id = `sha512("guardsync-pid" || lo32 || hi32)[0..32]`, identities sorted
     * unsigned. Exact port of GuardSync Rust `pairing_id`. No concatenation ambiguity (fixed
     * lengths + domain separation). Both inputs must be [PUBKEY_LEN] bytes.
     */
    fun pairingId(aIdentityPublic: ByteArray, bIdentityPublic: ByteArray): ByteArray {
        require(aIdentityPublic.size == PUBKEY_LEN && bIdentityPublic.size == PUBKEY_LEN) {
            "identity keys must be $PUBKEY_LEN bytes"
        }
        val ordered = if (SafetyNumber.compareUnsigned(aIdentityPublic, bIdentityPublic) <= 0)
            aIdentityPublic to bIdentityPublic else bIdentityPublic to aIdentityPublic
        val buf = ByteArray(PID_DOMAIN.size + PUBKEY_LEN * 2)
        System.arraycopy(PID_DOMAIN, 0, buf, 0, PID_DOMAIN.size)
        System.arraycopy(ordered.first, 0, buf, PID_DOMAIN.size, PUBKEY_LEN)
        System.arraycopy(ordered.second, 0, buf, PID_DOMAIN.size + PUBKEY_LEN, PUBKEY_LEN)
        return SafetyNumber.sha512(buf).copyOf(32)
    }

    // ---------- misc ----------

    fun nowUnix(): Long = System.currentTimeMillis() / 1000L

    /** Fresh random [PAYLOAD_NONCE_LEN]-byte nonce (exposed for callers building payloads manually). */
    fun randomPayloadNonce(): ByteArray = ByteArray(PAYLOAD_NONCE_LEN).also { random.nextBytes(it) }

    /** Base64url-no-pad encode (non-secret helper; **do not** use for secret key rendering). */
    fun b64e(data: ByteArray): String = Base64Url.encode(data)

    /**
     * Strict base64url-no-pad decode, bounded by [MAX_SEALED_B64_LEN] **encoded** characters and
     * [MAX_SEALED_BYTES] **decoded** bytes (DoS caps).
     * Throws [QrPairingException.Malformed] on over-length or invalid input.
     */
    fun b64d(s: String): ByteArray {
        if (s.length > MAX_SEALED_B64_LEN) throw QrPairingException.Malformed("base64url length")
        // Check decoded size before allocating: 64 KiB of base64 would decode to 48 KiB.
        if (s.length.toLong() * 6L / 8L > MAX_SEALED_BYTES) {
            throw QrPairingException.Malformed("base64url decoded length")
        }
        return try { Base64Url.decode(s) } catch (e: IllegalArgumentException) {
            throw QrPairingException.Malformed("base64url")
        }
    }

    // ---------- internals ----------

    private fun aad(pairingId: ByteArray?): ByteArray {
        // Caller AAD is only the pairing id; QrSealing itself prepends the envelope version.
        // Effective AAD is therefore still `version || pairing_id` (matches GuardSync Rust),
        // but the version binding no longer depends on every caller remembering to add it.
        // Callers pass a defensive snapshot (see snapshotPairingId), so no second copy here.
        return pairingId ?: ByteArray(0)
    }

    /** UTF-8 decode that rejects malformed input instead of replacing it with U+FFFD. */
    private fun decodeUtf8Strict(bytes: ByteArray): String {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            throw QrPairingException.Malformed("payload is not valid UTF-8")
        }
    }

    internal fun saturatingAdd(a: Long, b: Long): Long {
        val r = a + b
        // overflow iff signs of a,b equal and differ from result sign
        return if (((a xor r) and (b xor r)) < 0) if (b > 0) Long.MAX_VALUE else Long.MIN_VALUE else r
    }
}

/**
 * One non-secret replay entry, suitable for durable persistence.
 *
 * Contains only public routing values: the pairing id (base64url, empty for `null` AAD), the
 * payload nonce (base64url) and the unix second after which it is invalid.
 */
data class QrReplayEntry(
    val pairingIdB64: String,
    val nonceB64: String,
    val expiresUnix: Long,
)

/**
 * Non-secret replay state snapshot: the remembered entries plus the clock high-water mark.
 *
 * Persist it atomically if you need replay protection across restarts, then restore it with
 * [QrPairing.seedReplayState] before opening QRs. The high-water mark prevents a clock rollback
 * after restart from re-arming entries that already expired.
 *
 * **Snapshot integrity is the caller's responsibility.** Seeding rejects a high-water mark
 * outside `[0, nowUnix + MAX_FUTURE_SKEW_SECS]` rather than clamping it, but a caller that
 * persists attacker-modifiable state can still suppress pairings (by restoring a higher valid
 * mark) or re-arm replays (by dropping entries).
 */
data class QrReplaySnapshot(
    val entries: List<QrReplayEntry>,
    val highWaterUnix: Long,
)

/**
 * Bounded, thread-safe, in-memory seen-set for opened pairing payloads.
 *
 * Entries are keyed by `(pairingId, nonceB64)` and kept at most until the expiry supplied by the
 * caller ([QrPairing.replayExpiryUnix] uses the earlier of `expiresUnix` and the 183-day rotation
 * bound). A clock high-water mark ([nowSeen]) makes the purge monotonic: once time was observed
 * past an expiry, a later clock rollback cannot make that payload valid again. Capacity is
 * [maxEntries] (256 by default): once full, the least-recently-used entry is evicted, which can
 * re-arm a replay for that evicted nonce. This guards **one process only**; use [snapshot]/[seed]
 * for durable persistence. Entries and the high-water mark are non-secret.
 */
internal class QrReplayCache(private val maxEntries: Int = QrPairing.MAX_REPLAY_ENTRIES) {

    init { require(maxEntries > 0) { "maxEntries must be positive" } }

    private data class Key(val pairingIdB64: String, val nonceB64: String)

    private val lock = Any()

    /**
     * Monotonic view of time: max of every [nowUnix] ever passed to [record] or [seed].
     * Starts at the unix epoch so a fresh snapshot always satisfies the `[0, ...]` seed range.
     */
    private var nowSeen = 0L

    /** Access-order LRU: iteration starts at the least recently used entry. */
    private val seen = object : LinkedHashMap<Key, Long>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Key, Long>): Boolean =
            size > maxEntries
    }

    private fun advanceNow(nowUnix: Long) {
        if (nowUnix > nowSeen) nowSeen = nowUnix
    }

    /**
     * Records [nonceB64] for [pairingId]. Returns `true` iff this pair is acceptable; `false` for
     * a replay **or** when [expiresUnix] is already past the clock high-water mark (a rolled-back
     * clock must not revive it). [nowUnix] is the caller's clock; [expiresUnix] bounds retention.
     */
    fun record(pairingId: ByteArray?, nonceB64: String, nowUnix: Long, expiresUnix: Long): Boolean {
        val key = Key(pairingId?.let { Base64Url.encode(it) } ?: "", nonceB64)
        synchronized(lock) {
            advanceNow(nowUnix)
            val effectiveNow = nowSeen
            val entries = seen.entries.iterator()
            while (entries.hasNext()) {
                if (entries.next().value <= effectiveNow) entries.remove()
            }
            // Reject even if the entry was already purged: expiry is a property of the payload.
            if (expiresUnix <= effectiveNow) return false
            // Access-order get: a replay keeps the entry warm in the LRU.
            if (seen[key] != null) return false
            seen[key] = expiresUnix
            return true
        }
    }

    /** Removes one entry; returns `true` iff it was present. Other entries are untouched. */
    fun discard(pairingId: ByteArray?, nonceB64: String): Boolean {
        val key = Key(pairingId?.let { Base64Url.encode(it) } ?: "", nonceB64)
        synchronized(lock) { return seen.remove(key) != null }
    }

    /** Non-secret snapshot for durable persistence (entries are in LRU order). */
    fun snapshot(): QrReplaySnapshot = synchronized(lock) {
        QrReplaySnapshot(
            entries = seen.entries.map { QrReplayEntry(it.key.pairingIdB64, it.key.nonceB64, it.value) },
            highWaterUnix = nowSeen,
        )
    }

    /**
     * Restores a [snapshot] taken by [snapshot], advancing the clock high-water mark to at least
     * the snapshot's. Entries already expired under that mark are skipped.
     *
     * `highWaterUnix` must lie in `[0, nowUnix + MAX_FUTURE_SKEW_SECS]`; an out-of-range value is
     * rejected with [IllegalArgumentException] (never clamped). Malformed entries are rejected
     * the same way. Nothing is applied when validation fails.
     */
    fun seed(snapshot: QrReplaySnapshot, nowUnix: Long) {
        require(snapshot.entries.size <= maxEntries) { "snapshot exceeds capacity" }
        // A corrupt/future high-water would permanently reject every scan; reject the snapshot
        // instead of silently clamping it.
        require(snapshot.highWaterUnix >= 0) { "highWaterUnix must be non-negative" }
        require(snapshot.highWaterUnix <= QrPairing.saturatingAdd(nowUnix, QrPairing.MAX_FUTURE_SKEW_SECS)) {
            "highWaterUnix is beyond the allowed clock skew"
        }
        for (e in snapshot.entries) {
            require(e.pairingIdB64.length <= QrPairing.MAX_SEALED_B64_LEN) { "pairingId too long" }
            require(e.nonceB64.length <= QrPairing.MAX_SEALED_B64_LEN) { "nonce too long" }
            if (e.pairingIdB64.isNotEmpty()) {
                try { Base64Url.decode(e.pairingIdB64) } catch (x: IllegalArgumentException) {
                    throw IllegalArgumentException("pairingId is not base64url", x)
                }
            }
            val nonce = try { Base64Url.decode(e.nonceB64) } catch (x: IllegalArgumentException) {
                throw IllegalArgumentException("nonce is not base64url", x)
            }
            require(nonce.size == QrPairing.PAYLOAD_NONCE_LEN) { "nonce length" }
        }
        synchronized(lock) {
            if (snapshot.highWaterUnix > nowSeen) nowSeen = snapshot.highWaterUnix
            advanceNow(nowUnix)
            for (e in snapshot.entries) {
                if (e.expiresUnix <= nowSeen) continue
                seen[Key(e.pairingIdB64, e.nonceB64)] = e.expiresUnix
            }
        }
    }

    /**
     * Full reset: drops all remembered entries **and** the clock high-water mark. Only for an
     * explicit fresh-session/test reset; keeping stale entries but lowering the high-water would
     * re-arm replays, and dropping both is the deliberate "forget everything" action.
     */
    fun clear() {
        synchronized(lock) {
            seen.clear()
            nowSeen = 0L
        }
    }

    /** Current number of remembered entries (tests / diagnostics; never a secret). */
    fun size(): Int = synchronized(lock) { seen.size }
}

/** A non-secret QR-pairing payload. Contains **no** secret key material. */
data class QrPairingPayload(
    val version: Int,
    val deviceId: String,
    val deviceName: String,
    /** base64url-no-pad 32-byte identity **public** key. */
    val identityPublicB64: String,
    /** base64url-no-pad 32-byte ephemeral **public** key. */
    val ephemeralPublicB64: String,
    val createdUnix: Long,
    val expiresUnix: Long,
    /** base64url-no-pad random 32-byte nonce (replay + uniqueness). */
    val nonceB64: String,
    /** Informational counter; **not** enforced as monotonic (the nonce is the replay key). */
    val counter: Long,
) {
    /** Decoded 32-byte identity public key. */
    fun identityPublic(): ByteArray = strictB64(QrPairing.PUBKEY_LEN, identityPublicB64, "identityPublicB64")

    /** Decoded 32-byte ephemeral public key. */
    fun ephemeralPublic(): ByteArray = strictB64(QrPairing.PUBKEY_LEN, ephemeralPublicB64, "ephemeralPublicB64")

    /** Decoded random nonce. */
    fun nonce(): ByteArray = strictB64(QrPairing.PAYLOAD_NONCE_LEN, nonceB64, "nonceB64")

    /** Safety number between this payload's identity and a peer identity public key. */
    fun safetyNumberWith(peerIdentityPublic: ByteArray): String =
        SafetyNumber.safetyNumber(identityPublic(), peerIdentityPublic)

    /** Canonical JSON, deterministic field order, no secrets. */
    fun toCanonicalJson(): String {
        val sb = StringBuilder(256)
        sb.append('{')
        field(sb, "version", version.toString(), first = true)
        field(sb, "deviceId", MiniJson.quoted(deviceId))
        field(sb, "deviceName", MiniJson.quoted(deviceName))
        field(sb, "identityPublicB64", MiniJson.quoted(identityPublicB64))
        field(sb, "ephemeralPublicB64", MiniJson.quoted(ephemeralPublicB64))
        field(sb, "createdUnix", createdUnix.toString())
        field(sb, "expiresUnix", expiresUnix.toString())
        field(sb, "nonceB64", MiniJson.quoted(nonceB64))
        field(sb, "counter", counter.toString())
        sb.append('}')
        return sb.toString()
    }

    /** Validate protocol version + canonical encodings + time bounds. Throws [QrPairingException]. */
    fun validate(nowUnix: Long) {
        if (version != QrPairing.PAIRING_VERSION) throw QrPairingException.UnsupportedVersion(version)
        if (deviceId.isEmpty() || deviceId.length > QrPairing.MAX_DEVICE_ID_LEN) throw QrPairingException.Malformed("deviceId")
        if (deviceName.length > QrPairing.MAX_DEVICE_NAME_LEN) throw QrPairingException.Malformed("deviceName")
        if (!MiniJson.isWellFormedUtf16(deviceId)) throw QrPairingException.Malformed("deviceId UTF-16")
        if (!MiniJson.isWellFormedUtf16(deviceName)) throw QrPairingException.Malformed("deviceName UTF-16")
        // canonical key/nonce checks (length + strict base64url)
        identityPublic(); ephemeralPublic(); nonce()
        if (counter < 0) throw QrPairingException.Malformed("counter negative")
        // Bounded future skew for clock differences; expiry and rotation below stay strict.
        if (createdUnix > QrPairing.saturatingAdd(nowUnix, QrPairing.MAX_FUTURE_SKEW_SECS))
            throw QrPairingException.Expired("clock skew: createdUnix too far in the future")
        // rotation + own expiry; inclusive boundary on rotation, exclusive end on expiresUnix; safe direction
        if (nowUnix >= expiresUnix) throw QrPairingException.Expired("expiresUnix reached")
        if (QrPairing.saturatingAdd(createdUnix, QrPairing.ROTATION_PERIOD_SECS) <= nowUnix)
            throw QrPairingException.Expired("rotation period elapsed")
    }

    companion object {
        /** Strict parse of canonical JSON produced by [toCanonicalJson]. Fail-closed. */
        fun fromJson(json: String): QrPairingPayload {
            val root = try { MiniJson.parse(json) } catch (e: JsonException) {
                throw QrPairingException.Malformed("json: ${e.message}")
            }
            if (root !is Json.JObj) throw QrPairingException.Malformed("not a JSON object")
            fun reqStr(k: String): String = (root[k] as? Json.JStr)?.value
                ?: throw QrPairingException.Malformed("missing string '$k'")
            fun reqLong(k: String): Long = try { (root[k] as? Json.JNum)?.asLong()
                ?: throw QrPairingException.Malformed("missing number '$k'") }
                catch (e: JsonException) { throw QrPairingException.Malformed("number '$k'") }
            val version = reqLong("version").let {
                if (it < Int.MIN_VALUE.toLong() || it > Int.MAX_VALUE.toLong()) throw QrPairingException.Malformed("version range")
                it.toInt()
            }
            return QrPairingPayload(
                version = version,
                deviceId = reqStr("deviceId"),
                deviceName = reqStr("deviceName"),
                identityPublicB64 = reqStr("identityPublicB64"),
                ephemeralPublicB64 = reqStr("ephemeralPublicB64"),
                createdUnix = reqLong("createdUnix"),
                expiresUnix = reqLong("expiresUnix"),
                nonceB64 = reqStr("nonceB64"),
                counter = reqLong("counter"),
            )
        }

        private fun field(sb: StringBuilder, key: String, jsonValue: String, first: Boolean = false) {
            if (!first) sb.append(',')
            sb.append(MiniJson.quoted(key)).append(':').append(jsonValue)
        }

        private fun strictB64(len: Int, s: String, name: String): ByteArray {
            val bytes = try { Base64Url.decode(s) } catch (e: IllegalArgumentException) {
                throw QrPairingException.Malformed("$name not canonical base64url")
            }
            if (bytes.size != len) throw QrPairingException.Malformed("$name length ${bytes.size} != $len")
            return bytes
        }
    }
}

/** Failure modes. Messages **never** contain secret material. */
sealed class QrPairingException(message: String) : Exception(message) {
    class Malformed(message: String) : QrPairingException("malformed: $message")
    class UnsupportedVersion(val version: Int) : QrPairingException("unsupported version: $version")
    class Expired(message: String) : QrPairingException("expired: $message")
    /** The same authenticated payload was opened before (in-memory replay seen-set). */
    class Replay : QrPairingException("replay: pairing payload already opened")
    /** AES-GCM authentication failed (tamper / wrong key / wrong AAD). No detail (no oracle). */
    class Auth(message: String = "authentication failed") : QrPairingException(message)
    /** QR generation could not fit payload. */
    class TooLarge(message: String) : QrPairingException("too large: $message")
    /** Underlying JCA failure. */
    class Crypto(message: String) : QrPairingException("crypto: $message")
}

/**
 * AES-256 key material. **No external secrets**: generated on-device ([generate]) or supplied by
 * the caller; never persisted, transmitted, logged, or rendered. `toString` is redacted; call
 * [wipe] when done. Not a `data class`.
 *
 * After [wipe], every use throws [IllegalStateException]: a destroyed key is never silently
 * reinterpreted as an all-zero key.
 */
class PairingKey private constructor(private val key: ByteArray) {

    @Volatile
    private var destroyed = false

    init { require(key.size == QrPairing.KEY_LEN) { "AES-256 key must be ${QrPairing.KEY_LEN} bytes" } }

    /** Whether [wipe] has run. A destroyed key can never be used again. */
    val isDestroyed: Boolean get() = destroyed

    /**
     * Internal copy for handing to JCA; never expose publicly; never log.
     *
     * The returned array is an independent copy: [wipe] cannot revoke it. A caller that already
     * obtained a copy may keep using it - see the in-flight window documented on [wipe].
     * @throws IllegalStateException if the key was [wipe]d.
     */
    internal fun keyBytesCopy(): ByteArray = synchronized(this) {
        check(!destroyed) { "PairingKey has been wiped" }
        key.copyOf()
    }

    /**
     * Best-effort zeroization of the in-memory key; idempotent. New uses are refused afterwards
     * ([keyBytesCopy] and therefore sealing/opening throw [IllegalStateException]).
     *
     * Honest limits: this wipes only the one array owned here. An operation that **already**
     * copied the key before [wipe] runs is not stopped - the in-flight window lasts until that
     * operation finishes, and its copy (plus any `SecretKeySpec`/cipher-internal copies) is
     * outside this object's control. The JVM/JCA may hold further copies, and GC-managed memory
     * cannot be reliably scrubbed. Zeroization is defense-in-depth, not a guarantee.
     */
    fun wipe() {
        synchronized(this) {
            if (destroyed) return
            java.util.Arrays.fill(key, 0.toByte())
            destroyed = true
        }
    }

    /** Redacted; never reveals key material. */
    override fun toString(): String = "PairingKey(REDACTED)"

    companion object {
        /** Fresh AES-256 key from OS CSPRNG. */
        fun generate(): PairingKey {
            val k = ByteArray(QrPairing.KEY_LEN)
            SecureRandom().nextBytes(k)
            return PairingKey(k)
        }

        /** Wrap caller-supplied 32 bytes (copied). Caller must not log the source. */
        fun fromBytes(bytes: ByteArray): PairingKey = PairingKey(bytes.copyOf())
    }
}
