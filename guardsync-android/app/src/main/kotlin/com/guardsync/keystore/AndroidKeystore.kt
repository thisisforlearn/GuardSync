package com.guardsync.keystore

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.ProviderException
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/*
 * GuardSync Android Keystore wrapping.
 *
 * Relationship to existing GuardSync concepts (see Rust `guardsync` core, `src/keystore.rs`,
 * `src/crypto.rs`, `src/lib.rs`, and `com.guardsync.MainActivity`):
 *
 *  - `GSK1` is the portable GuardSync local-encrypted-secret blob produced by the Rust core
 *    `keystore::seal_secret` (NOT re-implemented here; Android has no Argon2id / AES-256-GCM-SIV
 *    in `javax.crypto`, and GuardSync forbids inventing a custom cipher). Inner layout:
 *      MAGIC(4)="GSK1" || BLOB_VERSION(1)=1 || SALT(16) || ENVELOPE
 *      ENVELOPE = ENVELOPE_VERSION(1)=1 || NONCE(12) || CIPHERTEXT || TAG(16)
 *      AEAD = AES-256-GCM-SIV; KDF = Argon2id (ctx "guardsync-keystore" || name); AAD = name.
 *    This class validates the `GSK1` envelope and WRAPS / UNWRAPS those bytes; it never tries to
 *    re-derive the inner key and never exposes the inner plaintext secret it contains.
 *
 *  - Hardware-backed key wrapping: an AES-256 key is generated inside **Android Keystore**
 *    (`KeyStore.getInstance("AndroidKeyStore")`) and is NON-EXPORTABLE. On devices with a secure
 *    element, **StrongBox** is requested first (`setIsStrongBoxBacked(true)`, API 28+) and we fall
 *    back to TEE / secure-hardware Keystore when StrongBox is unavailable; actual residency is
 *    reported honestly via [hardwareStatus] / [isHardwareBacked] using `KeyInfo`, not assumed.
 *
 *  - Outer wrapped format produced here (the only thing persisted; never plaintext):
 *      WRAPPED_MAGIC(4)="GWK1" || WRAPPED_VERSION(1) || IV(12) || CIPHERTEXT || TAG(16)
 *    AEAD = **AES-256-GCM / NoPadding** (`AES/GCM/NoPadding`), 96-bit IV from the provider
 *    (`setRandomizedEncryptionRequired(true)`; IV never reused), 128-bit tag. AAD is versioned;
 *    a version is never reused for different AAD semantics:
 *      v1 (legacy, read-only): AAD = "GWK1" || 0x01
 *      v2 (legacy, read-only): AAD = "GWK1" || 0x02
 *      v3 (all new writes):    AAD = "GWK1" || 0x03 || NAME_DOMAIN(1)
 *                                    || NAME_LEN(4, big-endian) || NAME(strict UTF-8)
 *    NAME_DOMAIN is 0 for an absent (null) name and 1 for a present name (even empty), so null
 *    and "" never collide. Names with malformed UTF-16 (unpaired surrogates) are rejected rather
 *    than silently replacement-encoded. Version 2 is ALSO accepted with the historical
 *    name-bearing AADs written by this project's intermediate builds (read-only; see
 *    [aadCandidatesForRead]); version 3 never falls back to any other AAD.
 *    A tampered, truncated or renamed blob fails closed. v1/v2 blobs remain readable; they are
 *    NOT name-bound (moving one to another name still decrypts - a legacy weakness) and are
 *    migrated to v3 under the requested name on read by [SecretStore]. The version byte itself
 *    is authenticated, so a v3 blob cannot be downgraded to v2/v1. `GWK1` is intentionally
 *    distinct from inner `GSK1` so a wrapped blob is never mistaken for an inner `GSK1` secret
 *    blob. Outer magic is not secret.
 *
 *  - Locked-device hardening: on API 28+ the wrapping key is generated with
 *    `setUnlockedDeviceRequired(true)`, so it cannot be used while the device is locked. This
 *    raises the bar for an attacker who gets the locked device but does NOT defend against an
 *    attacker who already has it unlocked and can run code as the app (root/malware). Keys are
 *    deliberately NOT user-authentication-bound (`setUserAuthenticationRequired(false)`):
 *    GuardSync uses the vault from background work, and an auth-bound key would prompt or deny
 *    there. That trade-off is deliberate, not an oversight.
 *
 *  - No plaintext at rest: plaintext is only ever in memory transiently; nothing is written in
 *    clear; no `SharedPreferences`; app-private + `noBackupFilesDir` storage is [SecretStore]'s job.
 *
 *  - No clear backup: Android Keystore keys are device-bound, non-exportable and NOT backed up;
 *    only ciphertext may exist, and [SecretStore] keeps it in `noBackupFilesDir`. The app must keep
 *    `android:allowBackup="false"` (+ `android:fullBackupContent="false"` +
 *    `android:dataExtractionRules`) in `AndroidManifest.xml`. This file does NOT edit shared
 *    manifest/lib; see [BackupPolicy]. The shared `com.guardsync` manifest already sets
 *    `android:allowBackup="false"`; this code neither relies on that alone nor weakens it.
 *
 *  - No secrets logged: no `android.util.Log`, no `println`, no `System.err`, no secret/plaintext
 *    in exception messages or in any thrown [KeystoreOperationException]. Nothing here logs.
 *
 *  - No custom invented cipher, no "SGA-512"; AES-256 only; `com.guardsync` app id retained.
 *
 * Honest scope (not overclaimed): creating/using the wrapping key does not by itself prove a
 * hardware-backed TEE/StrongBox exists; [isHardwareBacked] inspects `KeyInfo`. `noBackup` storage
 * and `allowBackup=false` reduce backup leakage; they are not a substitute for OS sandboxing.
 * Plaintext `ByteArray`s returned to callers must be wiped ([GSK1.wipe]); the JVM cannot guarantee
 * secure erasure of caller-held or transiently-created arrays, strings, or key material inside the
 * platform provider. Inner `GSK1` confidentiality still depends on the Rust `guardsync` core.
 */

/** GuardSync `GSK1` portable secret-blob contract (mirrors Rust `guardsync::keystore`/`crypto`). */
object GSK1 {
    /** Blob magic; Rust `keystore::MAGIC`. ASCII "GSK1". Not secret. */
    const val MAGIC_STRING: String = "GSK1"

    /** Blob version; Rust `keystore::BLOB_VERSION`. */
    const val BLOB_VERSION: Byte = 1

    /** Magic length; Rust `keystore::MAGIC_LEN`. */
    const val MAGIC_LENGTH: Int = 4

    /** Blob-version length; Rust `keystore::BLOB_VER_LEN`. */
    const val BLOB_VERSION_LENGTH: Int = 1

    /** KDF salt length; Rust `crypto::SALT_LEN`. */
    const val SALT_LENGTH: Int = 16

    /** AEAD envelope version; Rust `crypto::ENVELOPE_VERSION`. */
    const val ENVELOPE_VERSION: Byte = 1

    /** Envelope-version length; Rust `keystore::ENV_VER_LEN`. */
    const val ENVELOPE_VERSION_LENGTH: Int = 1

    /** AEAD nonce length (AES-GCM-SIV inner); Rust `crypto::NONCE_LEN`. */
    const val NONCE_LENGTH: Int = 12

    /** AEAD tag length; Rust `keystore::TAG_LEN`. */
    const val TAG_LENGTH: Int = 16

    /** AES-256 key length; Rust `crypto::KEY_LEN`. */
    const val KEY_LENGTH: Int = 32

    /** Minimum sealed-blob length; Rust `keystore::MIN_BLOB_LEN`. */
    const val MIN_BLOB_LENGTH: Int =
        MAGIC_LENGTH + BLOB_VERSION_LENGTH + SALT_LENGTH +
            ENVELOPE_VERSION_LENGTH + NONCE_LENGTH + TAG_LENGTH

    /** KDF domain-separation context; Rust `keystore::derive` ("guardsync-keystore"). */
    const val KDF_CONTEXT: String = "guardsync-keystore"

    /** Common GuardSync AAD/KDF `name`, e.g. Rust `keystore` test `"pairing_secret"`. Not secret. */
    const val DEFAULT_NAME: String = "pairing_secret"

    /** Max name (AAD/KDF context); Rust `keystore::MAX_NAME_LEN`. */
    const val MAX_NAME_LENGTH: Int = 4096

    /** Max secret; Rust `keystore::MAX_SECRET_LEN`. */
    const val MAX_SECRET_LENGTH: Int = 16 * 1024 * 1024

    /** Max password; Rust `keystore::MAX_PASSWORD_LEN`. */
    const val MAX_PASSWORD_LENGTH: Int = 4096

    /** 128-character generated pairing secret (`guardsync::keygen`, see `lib.rs`). Not secret here. */
    const val PAIRING_SECRET_LENGTH: Int = 128

    /** Raw `GSK1` magic bytes (a copy; do not mutate the source of truth). */
    val MAGIC: ByteArray
        get() = MAGIC_STRING.toByteArray(Charsets.US_ASCII)

    /**
     * True iff [data] is structurally a `GSK1` v1 blob: magic + blob version + min length +
     * inner envelope version. Does NOT verify AEAD (that needs the Rust `guardsync` key).
     */
    fun isGSK1(data: ByteArray): Boolean {
        if (data.size < MIN_BLOB_LENGTH) return false
        val magic = MAGIC
        for (i in magic.indices) if (data[i] != magic[i]) return false
        if (data[MAGIC_LENGTH] != BLOB_VERSION) return false
        val envVersionOffset = MAGIC_LENGTH + BLOB_VERSION_LENGTH + SALT_LENGTH
        if (data[envVersionOffset] != ENVELOPE_VERSION) return false
        return true
    }

    /** [isGSK1] or throw [IllegalArgumentException] with a generic message (no secret bytes). */
    fun requireGSK1(data: ByteArray): ByteArray {
        if (!isGSK1(data)) {
            throw IllegalArgumentException("not a GSK1 v1 blob (bad magic/version/length)")
        }
        return data
    }

    /** Best-effort wipe of a secret buffer (Rust `keystore::zeroize_buf` / `zeroize`). */
    fun wipe(buffer: ByteArray?) {
        buffer?.fill(0)
    }
}

/** Thrown on any Keystore / wrapping failure. Generic message; never contains secret material. */
open class KeystoreOperationException(
    message: String,
    cause: Throwable? = null,
) : GeneralSecurityException(message, cause)

/** Wrapped blob failed structural checks before any decryption was attempted. */
class MalformedWrappedBlobException(message: String) : KeystoreOperationException(message)

/**
 * Decryption was attempted but no wrapping key exists under the alias. Decryption never
 * generates a key; only encryption may. The message is fixed and contains no secret material.
 */
class WrappingKeyMissingException(message: String) : KeystoreOperationException(message)

/**
 * Structurally parsed outer blob. [aad] is derived from the blob version and the storage name
 * supplied by the caller; [iv] and [ciphertext] are transient copies owned by the parser and are
 * wiped by the decryption path.
 */
internal class ParsedWrappedBlob(
    val version: Byte,
    val iv: ByteArray,
    val ciphertext: ByteArray,
    val aad: ByteArray,
)

/** Honest report of where the wrapping key actually lives. Not a claim beyond `KeyInfo`. */
enum class HardwareStatus {
    /** No key yet / keystore unavailable. */
    Unavailable,

    /** Key exists but `KeyInfo` says software-only (not hardware-backed). */
    Software,

    /** Hardware-backed (TEE / secure hardware); `KeyInfo.isInsideSecureHardware`. */
    TrustedEnvironment,

    /** Hardware-backed in a StrongBox secure element (`SECURITY_LEVEL_STRONGBOX`, API 31+). */
    StrongBox,

    /** Keystore answered but level could not be determined. */
    Unknown,
    ;

    /** True only for [TrustedEnvironment] / [StrongBox]. */
    fun isHardwareBacked(): Boolean =
        this == TrustedEnvironment || this == StrongBox
}

/**
 * Honest outcome of the locked-device hardening (`setUnlockedDeviceRequired`) for the most
 * recent operation of this [AndroidKeystore] instance. `KeyInfo` does not expose this property,
 * so an existing key cannot be re-inspected: [Unknown] is reported rather than guessed. The
 * value is per-generation/per-instance, not a durable property of the stored key, and is reset
 * to [Unknown] whenever a key is loaded instead of generated.
 */
enum class LockedDeviceProtection {
    /** No key was generated by this instance, or the key was loaded; cannot be inspected. */
    Unknown,

    /** The generated key requires an unlocked device. */
    Enforced,

    /** The device rejected the parameter; the key was generated without it (usable while locked). */
    Unsupported,
}

/**
 * Why the last generated key differs from the preferred StrongBox + unlocked-device spec.
 * Recorded per generation so callers can report a downgrade instead of silently claiming the
 * strongest configuration. Reset to [Unknown] whenever a key is loaded instead of generated.
 */
enum class KeyGenerationDowngrade {
    /** No key was generated by this instance, or the key was loaded. */
    Unknown,

    /** The preferred StrongBox + locked-device combination succeeded. */
    None,

    /** StrongBox was unavailable; a TEE/software key was generated. */
    StrongBoxUnavailable,

    /** The device rejected locked-device protection; the key is usable while locked. */
    LockedDeviceUnsupported,

    /** Both StrongBox and locked-device protection had to be dropped. */
    StrongBoxAndLockedDevice,
}

/**
 * Android Keystore AES-256-GCM wrapping key.
 *
 * Construction loads (never creates plaintext) `KeyStore "AndroidKeyStore"`. The wrapping key is
 * generated lazily, non-exportable, `PURPOSE_ENCRYPT or PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`,
 * `ENCRYPTION_PADDING_NONE`, key size 256, `setRandomizedEncryptionRequired(true)`,
 * `setUserAuthenticationRequired(false)` (GuardSync needs the vault in background work; binding
 * to user authentication would prompt or deny there, so that is a deliberate trade-off, not an
 * oversight). On API 28+ generation first asks for `setUnlockedDeviceRequired(true)`; if the
 * device rejects that parameter, generation is retried without it and
 * [lockedDeviceProtection] honestly reports [LockedDeviceProtection.Unsupported] instead of
 * claiming protection. StrongBox is preferred on API 28+ but is best-effort, with the actual
 * residency reported by [hardwareStatus].
 *
 * Generation priority (documented deliberate order): (1) StrongBox + unlocked-device,
 * (2) TEE + unlocked-device, (3) StrongBox without unlocked-device, (4) TEE without it. Locked-
 * device protection is kept ahead of StrongBox because it is a use-time control against a
 * locked-device attacker; StrongBox is a hardware-extraction control. A downgrade is permanent
 * for the generated key, which is why [keyGenerationDowngrade] records what was given up.
 * Decryption requires an existing key ([WrappingKeyMissingException]); only encryption creates
 * one.
 *
 * Thread safety: all key operations on one alias are serialized by a process-wide per-alias lock
 * (shared with [SecretStore]), so two instances in this process cannot generate or delete the
 * same alias at the same time. Direct use is single-process only; [SecretStore] adds a
 * cross-process file lock for the persisted vault, and Android Keystore itself remains the final
 * authority on concurrent cross-process creation.
 *
 * Use-time failure path: if the key really requires an unlocked device and the device is locked,
 * the provider refuses the operation and callers get a generic [KeystoreOperationException]
 * ("encrypt failed" / "decrypt failed") with no secret material. That is expected; the app must
 * ask the user to unlock and retry. [hardwareStatus] reports key residency independently.
 */
class AndroidKeystore internal constructor(
    val keyAlias: String,
    private val preferStrongBox: Boolean,
    private val keyStore: KeyStore,
    private val keyGeneratorOverride:
        ((strongBox: Boolean, unlockedDeviceRequired: Boolean) -> SecretKey)? = null,
) {
    constructor() : this(DEFAULT_KEY_ALIAS, true, defaultKeyStore())

    constructor(keyAlias: String) : this(keyAlias, true, defaultKeyStore())

    constructor(keyAlias: String, preferStrongBox: Boolean) :
        this(keyAlias, preferStrongBox, defaultKeyStore())

    /**
     * Locked-device protection actually applied to the last key generated by this instance.
     * [LockedDeviceProtection.Unknown] when a key is loaded instead of generated: `KeyInfo`
     * cannot report it. Per-generation scope, not a durable property of the stored key.
     */
    @Volatile
    var lockedDeviceProtection: LockedDeviceProtection = LockedDeviceProtection.Unknown
        private set

    /** What the last generated key had to give up relative to the preferred spec. */
    @Volatile
    var keyGenerationDowngrade: KeyGenerationDowngrade = KeyGenerationDowngrade.Unknown
        private set

    /** Encrypt arbitrary bytes. Output is wrapped ciphertext only; input plaintext is not retained. */
    fun encrypt(plaintext: ByteArray): ByteArray =
        synchronized(aliasLock(keyAlias)) { encryptInternal(plaintext, storageName = null) }

    /**
     * Encrypt [plaintext] binding [storageName] into the current (v3) AEAD AAD, so the ciphertext
     * only authenticates under that same storage name. Use this whenever the blob is persisted
     * under a name (as [SecretStore] does).
     */
    fun encrypt(plaintext: ByteArray, storageName: String): ByteArray =
        synchronized(aliasLock(keyAlias)) { encryptInternal(plaintext, storageName) }

    /**
     * Encrypt a GuardSync `GSK1` blob. Requires [GSK1.isGSK1]; output is wrapped ciphertext,
     * NOT a `GSK1` blob. Recover the original `GSK1` bytes with [decryptGSK1].
     */
    fun encryptGSK1(gsk1Blob: ByteArray): ByteArray {
        GSK1.requireGSK1(gsk1Blob)
        return synchronized(aliasLock(keyAlias)) {
            encryptInternal(gsk1Blob, storageName = null)
        }
    }

    /** [encryptGSK1] with the storage name bound into the current (v3) AAD. */
    fun encryptGSK1(gsk1Blob: ByteArray, storageName: String): ByteArray {
        GSK1.requireGSK1(gsk1Blob)
        return synchronized(aliasLock(keyAlias)) { encryptInternal(gsk1Blob, storageName) }
    }

    /**
     * Decrypt a wrapped blob produced by [encrypt]. Reads v3, legacy v2 and legacy v1 blobs; the
     * authenticated version byte selects the AAD, so downgrade flips fail the tag. Caller must
     * [GSK1.wipe] the result.
     */
    fun decrypt(wrapped: ByteArray): ByteArray =
        synchronized(aliasLock(keyAlias)) { decryptInternal(wrapped, storageName = null) }

    /**
     * Decrypt a wrapped blob, authenticating [storageName] when the blob is v3. Legacy v1/v2
     * blobs ignore [storageName] (their AADs predate name binding) but stay readable for
     * migration by [SecretStore].
     */
    fun decrypt(wrapped: ByteArray, storageName: String): ByteArray =
        synchronized(aliasLock(keyAlias)) { decryptInternal(wrapped, storageName) }

    /**
     * Decrypt a wrapped `GSK1` blob and verify the recovered bytes are `GSK1`. On verification
     * failure the recovered buffer is wiped before throwing; no plaintext is leaked in the error.
     */
    fun decryptGSK1(wrapped: ByteArray): ByteArray =
        synchronized(aliasLock(keyAlias)) { decryptGSK1Internal(wrapped, storageName = null) }

    /** [decryptGSK1] with the storage name authenticated for v3 blobs. */
    fun decryptGSK1(wrapped: ByteArray, storageName: String): ByteArray =
        synchronized(aliasLock(keyAlias)) { decryptGSK1Internal(wrapped, storageName) }

    /**
     * True if a wrapping key currently exists under [keyAlias]; false only when the alias is
     * genuinely absent. Never creates one. A Keystore that cannot be read is an error, not
     * "absent": it throws [KeystoreOperationException] instead of returning false.
     */
    fun hasKey(): Boolean = synchronized(aliasLock(keyAlias)) {
        try {
            keyStore.load(null)
            keyStore.containsAlias(keyAlias)
        } catch (e: IOException) {
            throw KeystoreOperationException("could not read Android Keystore", e)
        } catch (e: CertificateException) {
            throw KeystoreOperationException("could not read Android Keystore", e)
        } catch (e: GeneralSecurityException) {
            throw KeystoreOperationException("could not read Android Keystore", e)
        } catch (e: ProviderException) {
            throw KeystoreOperationException("could not read Android Keystore", e)
        }
    }

    /**
     * Delete the wrapping key, if present. Idempotent: deleting an absent key is a no-op.
     * Wrapped blobs encrypted under it become unrecoverable. Takes the same per-alias lock as
     * encryption/decryption, so it cannot run in the middle of a key use. [SecretStore] can call
     * this automatically through `SecretStore.removeAndDeleteKeyWhenEmpty`.
     */
    fun deleteKey() {
        synchronized(aliasLock(keyAlias)) {
            try {
                keyStore.load(null)
                if (!keyStore.containsAlias(keyAlias)) return
                keyStore.deleteEntry(keyAlias)
            } catch (e: IOException) {
                throw KeystoreOperationException("failed to delete wrapping key", e)
            } catch (e: CertificateException) {
                throw KeystoreOperationException("failed to delete wrapping key", e)
            } catch (e: GeneralSecurityException) {
                throw KeystoreOperationException("failed to delete wrapping key", e)
            } catch (e: ProviderException) {
                throw KeystoreOperationException("failed to delete wrapping key", e)
            }
        }
    }

    /**
     * Honest `KeyInfo`-based hardware residency of the wrapping key. Mapping: no key or the
     * Keystore itself cannot be loaded -> [HardwareStatus.Unavailable]; key exists but its
     * `KeyInfo` cannot be read -> [HardwareStatus.Unknown]; otherwise the reported security
     * level (StrongBox / TEE / software).
     */
    fun hardwareStatus(): HardwareStatus = synchronized(aliasLock(keyAlias)) {
        try {
            keyStore.load(null)
        } catch (e: IOException) {
            return HardwareStatus.Unavailable
        } catch (e: CertificateException) {
            return HardwareStatus.Unavailable
        } catch (e: GeneralSecurityException) {
            return HardwareStatus.Unavailable
        } catch (e: ProviderException) {
            return HardwareStatus.Unavailable
        }
        val key = try {
            keyStore.getKey(keyAlias, null) as? SecretKey
        } catch (e: GeneralSecurityException) {
            return HardwareStatus.Unknown
        } catch (e: ProviderException) {
            return HardwareStatus.Unknown
        } ?: return HardwareStatus.Unavailable
        val info = keyInfo(key) ?: return HardwareStatus.Unknown
        val securityLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel
        } else {
            null
        }
        hardwareStatusFor(Build.VERSION.SDK_INT, securityLevel, info.isInsideSecureHardware)
    }

    /** True iff `KeyInfo` proves hardware backing. Does not create a key. */
    fun isHardwareBacked(): Boolean = hardwareStatus().isHardwareBacked()

    // ---- internals ----

    private fun encryptInternal(plaintext: ByteArray, storageName: String?): ByteArray {
        // Validate/encode the name BEFORE a key is created or used.
        val aad = aadFor(WRAPPED_VERSION, storageName)
        try {
            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            cipher.updateAAD(aad)
            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LENGTH_BYTES) {
                throw KeystoreOperationException("provider did not supply a 96-bit IV")
            }
            val ciphertext = cipher.doFinal(plaintext)
            try {
                val out = ByteArray(WRAPPED_HEADER_LENGTH + ciphertext.size)
                wrappedMagicBytes.copyInto(out, 0)
                out[wrappedMagicBytes.size] = WRAPPED_VERSION
                iv.copyInto(out, wrappedMagicBytes.size + 1)
                ciphertext.copyInto(out, WRAPPED_HEADER_LENGTH)
                return out
            } finally {
                // Ciphertext/IV are not plaintext, but wipe transient copies anyway; never wipe caller input.
                ciphertext.fill(0)
                iv.fill(0)
            }
        } catch (e: KeystoreOperationException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw KeystoreOperationException("encrypt failed", e)
        } catch (e: ProviderException) {
            throw KeystoreOperationException("encrypt failed", e)
        } catch (e: RuntimeException) {
            throw KeystoreOperationException("encrypt failed", e)
        }
    }

    private fun decryptInternal(wrapped: ByteArray, storageName: String?): ByteArray {
        val parsed = parseWrapped(wrapped, storageName)
        try {
            val key = requireKey()
            var lastTagFailure: GeneralSecurityException? = null
            for (aad in aadCandidatesForRead(parsed.version, storageName, parsed.aad)) {
                try {
                    return decryptWithAad(key, parsed, aad)
                } catch (e: AEADBadTagException) {
                    lastTagFailure = e
                } catch (e: BadPaddingException) {
                    lastTagFailure = e
                } catch (e: GeneralSecurityException) {
                    throw KeystoreOperationException("decrypt failed", e)
                } catch (e: RuntimeException) {
                    throw KeystoreOperationException("decrypt failed", e)
                }
            }
            // AEAD tag failure -> fail closed; no secret in message.
            throw KeystoreOperationException("decrypt failed", lastTagFailure)
        } finally {
            parsed.iv.fill(0)
            parsed.ciphertext.fill(0) // ciphertext, not plaintext; wipe transient copy
        }
    }

    private fun decryptWithAad(key: SecretKey, parsed: ParsedWrappedBlob, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(GCM_TAG_LENGTH_BITS, parsed.iv),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(parsed.ciphertext)
    }

    private fun decryptGSK1Internal(wrapped: ByteArray, storageName: String?): ByteArray {
        val recovered = decryptInternal(wrapped, storageName)
        try {
            GSK1.requireGSK1(recovered)
            return recovered
        } catch (t: Throwable) {
            GSK1.wipe(recovered)
            throw t
        }
    }

    /**
     * Encryption only: returns the existing key or generates one. Caller holds the per-alias
     * lock. Never replaces an existing alias.
     */
    private fun getOrCreateKey(): SecretKey {
        loadExistingKeyForReuse()?.let { return it }
        return generateKeyWithFallbacks()
    }

    /** Decryption only: never generates. Caller holds the per-alias lock. */
    private fun requireKey(): SecretKey {
        val key = loadExistingKey() ?: throw WrappingKeyMissingException("wrapping key missing")
        resetGenerationReport()
        return key
    }

    /** Reports are per-generation; loading an existing key cannot be inspected (F7). */
    private fun resetGenerationReport() {
        lockedDeviceProtection = LockedDeviceProtection.Unknown
        keyGenerationDowngrade = KeyGenerationDowngrade.Unknown
    }

    private fun loadExistingKeyForReuse(): SecretKey? =
        loadExistingKey()?.also { resetGenerationReport() }

    /** Caller holds the per-alias lock. */
    private fun loadExistingKey(): SecretKey? =
        try {
            keyStore.load(null)
            val key = keyStore.getKey(keyAlias, null)
            if (key == null) {
                null
            } else {
                key as? SecretKey
                    ?: throw KeystoreOperationException("wrapping key alias holds an unsupported entry")
            }
        } catch (e: KeystoreOperationException) {
            throw e
        } catch (e: IOException) {
            throw KeystoreOperationException("could not load wrapping key", e)
        } catch (e: CertificateException) {
            throw KeystoreOperationException("could not load wrapping key", e)
        } catch (e: GeneralSecurityException) {
            throw KeystoreOperationException("could not load wrapping key", e)
        } catch (e: ProviderException) {
            throw KeystoreOperationException("could not load wrapping key", e)
        } catch (e: RuntimeException) {
            throw KeystoreOperationException("could not load wrapping key", e)
        }

    /**
     * Try the StrongBox / locked-device combinations in the documented priority order. Caller
     * holds the per-alias lock. Before every attempt (and after the last failure) the alias is
     * reloaded, so an existing key is reused and never overwritten.
     */
    private fun generateKeyWithFallbacks(): SecretKey {
        val wantStrongBox = keyHardeningFor(Build.VERSION.SDK_INT, preferStrongBox).strongBoxRequested
        val wantUnlocked =
            keyHardeningFor(Build.VERSION.SDK_INT, strongBox = true).unlockedDeviceRequired
        val attempts = buildList {
            if (wantStrongBox && wantUnlocked) add(true to true)
            if (wantUnlocked) add(false to true)
            if (wantStrongBox) add(true to false)
            add(false to false)
        }.distinct()

        var lastFailure: Exception? = null
        for ((strongBox, unlockedDeviceRequired) in attempts) {
            loadExistingKeyForReuse()?.let { return it }
            try {
                val key = generateKey(strongBox, unlockedDeviceRequired)
                lockedDeviceProtection = if (unlockedDeviceRequired) {
                    LockedDeviceProtection.Enforced
                } else {
                    LockedDeviceProtection.Unsupported
                }
                keyGenerationDowngrade = generationDowngrade(
                    strongBox = strongBox,
                    unlockedDeviceRequired = unlockedDeviceRequired,
                    wantStrongBox = wantStrongBox,
                    wantUnlocked = wantUnlocked,
                )
                return key
            } catch (e: RuntimeException) {
                lastFailure = e
            } catch (e: GeneralSecurityException) {
                lastFailure = e
            }
        }
        // Another instance/process may have created the alias while every attempt failed.
        loadExistingKeyForReuse()?.let { return it }
        throw KeystoreOperationException("could not create wrapping key", lastFailure)
    }

    private fun generationDowngrade(
        strongBox: Boolean,
        unlockedDeviceRequired: Boolean,
        wantStrongBox: Boolean,
        wantUnlocked: Boolean,
    ): KeyGenerationDowngrade {
        val lostStrongBox = wantStrongBox && !strongBox
        val lostUnlocked = wantUnlocked && !unlockedDeviceRequired
        return when {
            lostStrongBox && lostUnlocked -> KeyGenerationDowngrade.StrongBoxAndLockedDevice
            lostStrongBox -> KeyGenerationDowngrade.StrongBoxUnavailable
            lostUnlocked -> KeyGenerationDowngrade.LockedDeviceUnsupported
            else -> KeyGenerationDowngrade.None
        }
    }

    private fun generateKey(strongBox: Boolean, unlockedDeviceRequired: Boolean): SecretKey {
        keyGeneratorOverride?.let { return it(strongBox, unlockedDeviceRequired) }
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(
                keyHardeningFor(Build.VERSION.SDK_INT, strongBox).userAuthenticationRequired,
            )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            // Keep the explicit SDK check at the call sites: lint cannot infer it from the
            // KeyHardening data-class properties.
            if (unlockedDeviceRequired) builder.setUnlockedDeviceRequired(true)
            if (strongBox) builder.setIsStrongBoxBacked(true)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun keyInfo(key: SecretKey): KeyInfo? =
        try {
            KeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: ProviderException) {
            null
        }

    companion object {
        /** Android Keystore provider name. */
        const val KEYSTORE_PROVIDER: String = "AndroidKeyStore"

        /** AEAD transformation; no padding; 128-bit tag; 96-bit IV. */
        const val AES_TRANSFORMATION: String = "AES/GCM/NoPadding"

        /** AES key size. */
        const val KEY_SIZE_BITS: Int = 256

        /** GCM IV length (96-bit). */
        const val GCM_IV_LENGTH_BYTES: Int = 12

        /** GCM tag length (128-bit). */
        const val GCM_TAG_LENGTH_BITS: Int = 128

        /** GCM tag length in bytes. */
        const val GCM_TAG_LENGTH_BYTES: Int = 16

        /** Default wrapping-key alias; namespaced under `com.guardsync`. Not secret. */
        const val DEFAULT_KEY_ALIAS: String = "com.guardsync.keystore.GSK1_WRAP_V1"

        /** Outer wrapped magic; intentionally != inner `GSK1`. Not secret. */
        const val WRAPPED_MAGIC: String = "GWK1"

        /**
         * Current outer wrapped-format version (v3: domain byte + length + strict UTF-8 name).
         * Versions are never reused for different AAD semantics.
         */
        const val WRAPPED_VERSION: Byte = 3

        /** Legacy v2: AAD = magic || 0x02, no name binding. Read-only. */
        const val WRAPPED_VERSION_V2: Byte = 2

        /** Legacy v1: AAD = magic || 0x01, no name binding. Read-only. */
        const val WRAPPED_VERSION_V1: Byte = 1

        /** Big-endian length prefix of the storage name in the v3 AAD. */
        const val AAD_NAME_LENGTH_BYTES: Int = 4

        /** v3 AAD name-domain byte: the storage name was absent (null). */
        const val AAD_NAME_ABSENT: Byte = 0

        /** v3 AAD name-domain byte: the storage name was present (possibly empty). */
        const val AAD_NAME_PRESENT: Byte = 1

        private val wrappedMagicBytes: ByteArray = WRAPPED_MAGIC.toByteArray(Charsets.US_ASCII)

        private val legacyV1Aad: ByteArray = wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION_V1)

        /**
         * Wrapped magic bytes as a defensive copy. Previously a mutable public array, which let
         * a caller corrupt the AEAD; mutation now only affects the copy.
         */
        val WRAPPED_MAGIC_BYTES: ByteArray
            get() = wrappedMagicBytes.copyOf()

        /** Bytes before ciphertext: magic + version + IV. */
        val WRAPPED_HEADER_LENGTH: Int = wrappedMagicBytes.size + 1 + GCM_IV_LENGTH_BYTES

        /**
         * Legacy v1 AAD (magic || 0x01) as a defensive copy. Kept for read compatibility and
         * tests that craft old blobs; new writes use [aadFor] with [WRAPPED_VERSION].
         */
        val WRAPPED_AAD: ByteArray
            get() = legacyV1Aad.copyOf()

        /**
         * Process-wide locks, one per wrapping-key alias. Shared with [SecretStore] so key
         * use, generation and deletion for the same alias cannot interleave across instances.
         * This is process-wide, NOT cross-process. Entries live for the process lifetime; the
         * app uses a small fixed alias set.
         */
        private val aliasLocks: ConcurrentHashMap<String, Any> = ConcurrentHashMap()

        /** The shared lock for [alias]; see [aliasLocks]. */
        internal fun aliasLock(alias: String): Any {
            aliasLocks[alias]?.let { return it }
            val fresh = Any()
            return aliasLocks.putIfAbsent(alias, fresh) ?: fresh
        }

        private fun defaultKeyStore(): KeyStore =
            try {
                KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            } catch (e: IOException) {
                throw KeystoreOperationException("could not load Android Keystore", e)
            } catch (e: CertificateException) {
                throw KeystoreOperationException("could not load Android Keystore", e)
            } catch (e: GeneralSecurityException) {
                throw KeystoreOperationException("could not load Android Keystore", e)
            } catch (e: ProviderException) {
                throw KeystoreOperationException("could not load Android Keystore", e)
            }

        /**
         * AEAD AAD for [version]. v1 and v2 are legacy and name-independent (golden:
         * magic||0x01 and magic||0x02). v3 binds the storage name with a domain byte
         * (0 = absent/null, 1 = present, even empty), a 4-byte big-endian length and strict
         * UTF-8 bytes; malformed UTF-16 names are rejected, not replaced.
         */
        internal fun aadFor(version: Byte, storageName: String?): ByteArray = when (version) {
            WRAPPED_VERSION_V1 -> wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION_V1)
            WRAPPED_VERSION_V2 -> wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION_V2)
            WRAPPED_VERSION -> {
                val domain = if (storageName == null) AAD_NAME_ABSENT else AAD_NAME_PRESENT
                val nameBytes = if (storageName == null) ByteArray(0) else strictUtf8(storageName)
                val length =
                    ByteBuffer.allocate(AAD_NAME_LENGTH_BYTES).putInt(nameBytes.size).array()
                wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION, domain) + length + nameBytes
            }
            else -> throw MalformedWrappedBlobException("unsupported wrapped version")
        }

        /**
         * AAD candidates for reading [version].
         *
         * v3 has exactly one candidate: no fallback is ever attempted, preserving downgrade
         * resistance. v2 additionally accepts the historical intermediate layouts written by
         * this project's own builds: (a) `magic || 2 || len || UTF8(name)` using the historical
         * replacement encoder, and (b) `magic || 2 || domain || len || strict UTF8(name)`.
         * These are READ-ONLY compatibility candidates and are never produced again. If those
         * intermediate builds were unreleased, this is harmless; the golden v2 AAD remains the
         * primary candidate.
         */
        internal fun aadCandidatesForRead(
            version: Byte,
            storageName: String?,
            primary: ByteArray,
        ): List<ByteArray> {
            if (version != WRAPPED_VERSION_V2) return listOf(primary)
            val candidates = mutableListOf(primary)
            fun add(candidate: ByteArray?) {
                if (candidate != null && candidates.none { it.contentEquals(candidate) }) {
                    candidates += candidate
                }
            }
            add(historicalV2NamedAad(storageName))
            add(historicalV2DomainAad(storageName))
            return candidates
        }

        /** Historical v2 layout (a), including its replacement UTF-8 encoder. */
        private fun historicalV2NamedAad(storageName: String?): ByteArray {
            // Historical builds used String.toByteArray(UTF_8), which replaces malformed UTF-16.
            val nameBytes = (storageName ?: "").toByteArray(Charsets.UTF_8)
            val length = ByteBuffer.allocate(AAD_NAME_LENGTH_BYTES).putInt(nameBytes.size).array()
            return wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION_V2) + length + nameBytes
        }

        /** Historical v2 layout (b); null when the strict encoder would have rejected the name. */
        private fun historicalV2DomainAad(storageName: String?): ByteArray? =
            try {
                val domain = if (storageName == null) AAD_NAME_ABSENT else AAD_NAME_PRESENT
                val nameBytes = if (storageName == null) ByteArray(0) else strictUtf8(storageName)
                val length =
                    ByteBuffer.allocate(AAD_NAME_LENGTH_BYTES).putInt(nameBytes.size).array()
                wrappedMagicBytes + byteArrayOf(WRAPPED_VERSION_V2, domain) + length + nameBytes
            } catch (e: IllegalArgumentException) {
                null
            }

        /** Strict UTF-8 encoding; unpaired surrogates are rejected instead of replaced. */
        private fun strictUtf8(value: String): ByteArray {
            val encoder = Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            return try {
                val encoded = encoder.encode(CharBuffer.wrap(value))
                ByteArray(encoded.remaining()).also { encoded.get(it) }
            } catch (e: CharacterCodingException) {
                throw IllegalArgumentException("storage name is not well-formed UTF-16")
            }
        }

        /** Version byte of a structurally recognizable outer blob, or null for bad magic. */
        internal fun wrappedVersion(wrapped: ByteArray): Byte? {
            if (wrapped.size <= wrappedMagicBytes.size) return null
            if (!regionEquals(wrapped, wrappedMagicBytes)) return null
            return wrapped[wrappedMagicBytes.size]
        }

        /**
         * Parse and validate the outer header, deriving the AAD from the authenticated version
         * byte and [storageName]. v1/v2 are accepted for read compatibility (name-independent);
         * v3 authenticates the supplied name (the absent-name domain when null). The AAD is
         * dispatched by the stored version instead of blindly trying v3/v2/v1: the version byte
         * is authenticated, so a flipped version must fail rather than decrypt under another
         * version's AAD. Returned arrays are transient copies.
         */
        internal fun parseWrapped(wrapped: ByteArray, storageName: String?): ParsedWrappedBlob {
            if (wrapped.size < WRAPPED_HEADER_LENGTH + GCM_TAG_LENGTH_BYTES) {
                throw MalformedWrappedBlobException("wrapped blob too short")
            }
            val version = wrappedVersion(wrapped)
                ?: throw MalformedWrappedBlobException("bad wrapped magic")
            if (version != WRAPPED_VERSION_V1 &&
                version != WRAPPED_VERSION_V2 &&
                version != WRAPPED_VERSION
            ) {
                throw MalformedWrappedBlobException("unsupported wrapped version")
            }
            val ivStart = wrappedMagicBytes.size + 1
            val iv = wrapped.copyOfRange(ivStart, ivStart + GCM_IV_LENGTH_BYTES)
            val ciphertext = wrapped.copyOfRange(WRAPPED_HEADER_LENGTH, wrapped.size)
            val aad = try {
                aadFor(version, storageName)
            } catch (t: Throwable) {
                iv.fill(0)
                ciphertext.fill(0)
                throw t
            }
            return ParsedWrappedBlob(version, iv, ciphertext, aad)
        }

        private fun regionEquals(data: ByteArray, prefix: ByteArray): Boolean {
            if (data.size < prefix.size) return false
            for (i in prefix.indices) if (data[i] != prefix[i]) return false
            return true
        }
    }
}

/**
 * Pure `KeyInfo` mapping used by [AndroidKeystore.hardwareStatus]: API 31+ reports an explicit
 * security level (StrongBox / TEE / software); older APIs only expose `isInsideSecureHardware`.
 * [securityLevel] is null below API 31 because the getter does not exist there.
 */
internal fun hardwareStatusFor(
    sdkInt: Int,
    securityLevel: Int?,
    insideSecureHardware: Boolean,
): HardwareStatus {
    if (sdkInt >= Build.VERSION_CODES.S) {
        return when (securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareStatus.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareStatus.TrustedEnvironment
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> HardwareStatus.Software
            else -> HardwareStatus.Unknown
        }
    }
    return if (insideSecureHardware) {
        HardwareStatus.TrustedEnvironment
    } else {
        HardwareStatus.Software
    }
}

/**
 * Key-generation hardening policy; pure so tests can prove it without AndroidKeyStore.
 *
 * `setUnlockedDeviceRequired(true)` (API 28+) makes the key unusable while the device is locked.
 * It is deliberately NOT user-authentication-bound: GuardSync uses the vault from background
 * work, where a biometric/PIN prompt would break functionality. StrongBox is only requested on
 * API 28+.
 */
internal data class KeyHardening(
    val unlockedDeviceRequired: Boolean,
    val userAuthenticationRequired: Boolean,
    val strongBoxRequested: Boolean,
)

internal fun keyHardeningFor(sdkInt: Int, strongBox: Boolean): KeyHardening =
    KeyHardening(
        unlockedDeviceRequired = sdkInt >= Build.VERSION_CODES.P,
        userAuthenticationRequired = false,
        strongBoxRequested = strongBox && sdkInt >= Build.VERSION_CODES.P,
    )
