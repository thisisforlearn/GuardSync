package com.guardsync.keystore

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.cert.Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Shared plumbing for the keystore unit tests.
 *
 * Robolectric 4.18.1 ships no `AndroidKeyStore` JCA provider (nothing under org.robolectric or
 * androidx.test references it), so `KeyStore.getInstance("AndroidKeyStore")` throws and
 * [AndroidKeystore]'s real Keystore constructor cannot run in a plain JVM unit test. Tests are
 * therefore split honestly:
 *
 *  - Code paths that provably never touch the keystore (GSK1 validation, name validation, file
 *    bookkeeping, malformed-blob rejection) run against an [AndroidKeystore] whose keystore is
 *    either real or a constructor-free instance. That is only sound because those paths reject
 *    input before any key use; it does not pretend that hardware key wrapping works.
 *  - Wrapping-AAD logic runs against [FakeKeyStore]: a plain software AES key in an in-memory
 *    [KeyStore]. This exercises the real `AES/GCM/NoPadding` code and the v1/v2 AAD rules, but it
 *    says nothing about hardware backing or AndroidKeyStore behaviour.
 *  - Anything that needs the real Android Keystore first probes [aesGcmRoundtripWorks] and is
 *    skipped (JUnit assumption) when the environment has no usable AndroidKeyStore.
 */
internal object KeystoreTestSupport {

    private const val PROBE_ALIAS = "com.guardsync.test.probe"
    private const val NON_CRYPTO_ALIAS = "com.guardsync.test.noncrypto"

    /** Alias used by tests that build an [AndroidKeystore] around a [FakeKeyStore]. */
    const val SOFTWARE_ALIAS: String = "com.guardsync.test.software"

    /**
     * An [AndroidKeystore] for tests that never really use the keystore.
     *
     * Prefers a real instance when the environment has one. Under Robolectric the real
     * AndroidKeyStore constructor fails, so this falls back to an in-memory [FakeKeyStore]
     * (software AES only). Tests using it must reject input before any key use; they must not
     * claim AndroidKeyStore or hardware behaviour.
     */
    fun nonCryptoKeystore(): AndroidKeystore =
        try {
            AndroidKeystore(NON_CRYPTO_ALIAS, preferStrongBox = false)
        } catch (t: Throwable) {
            if (t is VirtualMachineError) throw t
            AndroidKeystore(NON_CRYPTO_ALIAS, preferStrongBox = false, keyStore = FakeKeyStore())
        }

    /** [AndroidKeystore] backed by [keyStore]; suitable for JVM AES-GCM roundtrip tests. */
    fun softwareKeystore(
        keyStore: FakeKeyStore,
        alias: String = SOFTWARE_ALIAS,
    ): AndroidKeystore = AndroidKeystore(alias, preferStrongBox = false, keyStore = keyStore)

    /**
     * Craft a legacy v1 wrapped blob with a software key (migration tests): v1 AAD is
     * `magic || 0x01`, with no storage-name binding.
     */
    fun wrapV1(key: SecretKey, plaintext: ByteArray): ByteArray =
        wrapLegacy(key, plaintext, AndroidKeystore.WRAPPED_VERSION_V1)

    /**
     * Craft a legacy v2 wrapped blob: v2 AAD is `magic || 0x02` (the original round-1 layout,
     * still name-independent).
     */
    fun wrapV2(key: SecretKey, plaintext: ByteArray): ByteArray =
        wrapLegacy(key, plaintext, AndroidKeystore.WRAPPED_VERSION_V2)

    /** Craft a wrapped blob with an explicit version byte and AAD (historical-format tests). */
    fun wrapWithAad(
        key: SecretKey,
        plaintext: ByteArray,
        version: Byte,
        aad: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(AndroidKeystore.AES_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)
        return AndroidKeystore.WRAPPED_MAGIC_BYTES +
            byteArrayOf(version) +
            cipher.iv +
            ciphertext
    }

    private fun wrapLegacy(key: SecretKey, plaintext: ByteArray, version: Byte): ByteArray =
        wrapWithAad(
            key,
            plaintext,
            version,
            AndroidKeystore.WRAPPED_MAGIC_BYTES + byteArrayOf(version),
        )

    /**
     * Honest capability probe for real AES-256-GCM wrapping: generate a key, encrypt, decrypt and
     * compare. Returns false (so callers can skip via a JUnit assumption) when AndroidKeyStore is
     * missing or broken; a false result is never treated as a pass. The probe key is deleted
     * afterwards.
     */
    fun aesGcmRoundtripWorks(): Boolean =
        try {
            val keystore = AndroidKeystore(PROBE_ALIAS, preferStrongBox = false)
            try {
                val plaintext = byteArrayOf(0x47, 0x53, 0x4B, 0x31) // "GSK1", not secret
                val wrapped = keystore.encrypt(plaintext)
                val recovered = keystore.decrypt(wrapped)
                try {
                    recovered.contentEquals(plaintext)
                } finally {
                    GSK1.wipe(plaintext)
                    GSK1.wipe(wrapped)
                    GSK1.wipe(recovered)
                }
            } finally {
                keystore.deleteKey()
            }
        } catch (t: Throwable) {
            if (t is VirtualMachineError) throw t
            false
        }

}

/**
 * Minimal in-memory [KeyStore] for JVM tests. NOT a security implementation: it holds plain
 * software [SecretKey]s so the wrapping format/AAD logic can be exercised where AndroidKeyStore
 * does not exist. It can deliberately simulate provider failures (load errors, delete errors).
 */
internal class FakeKeyStore private constructor(
    private val state: FakeKeyStoreState,
) : KeyStore(FakeKeyStoreSpi(state), TEST_PROVIDER, "FakeKeyStore") {

    constructor() : this(FakeKeyStoreState())

    /** Live entries; tests assert that decryption did not add one. */
    val keys: MutableMap<String, SecretKey> get() = state.keys

    /** When set, [KeyStore.load] throws it (to exercise keystore-load error handling). */
    var loadException: Exception?
        get() = state.loadException
        set(value) {
            state.loadException = value
        }

    /** When true, deleting a missing alias throws like some real providers do. */
    var throwOnMissingDelete: Boolean
        get() = state.throwOnMissingDelete
        set(value) {
            state.throwOnMissingDelete = value
        }

    /**
     * Optional one-shot gate inside [KeyStore.getKey], used to hold a crypto operation open
     * while another thread tests locking. Passing the gate blocks until [GetKeyGate.release].
     */
    var getKeyGate: GetKeyGate?
        get() = state.getKeyGate
        set(value) {
            state.getKeyGate = value
        }

    /** When set, [KeyStore.getKey] succeeds that many times and then throws. */
    var failGetKeyAfterCalls: Int?
        get() = state.failGetKeyAfterCalls
        set(value) {
            state.failGetKeyAfterCalls = value
        }

    /** When set, [KeyStore.deleteEntry] throws it (until cleared). */
    var deleteException: Exception?
        get() = state.deleteException
        set(value) {
            state.deleteException = value
        }

    fun putKey(alias: String, key: SecretKey = newSoftwareAesKey()) {
        state.keys[alias] = key
    }

    /** One-shot latch pair: `entered` fires on first pass, the caller waits for `release`. */
    class GetKeyGate {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        private val used = AtomicBoolean(false)

        internal fun pass() {
            if (used.compareAndSet(false, true)) {
                entered.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
        }
    }

    companion object {
        // Android's java.security.Provider takes a double version (the JDK takes a String);
        // unit tests compile against android.jar and run under Robolectric's android-all.
        private val TEST_PROVIDER: Provider =
            object : Provider("GuardSyncTest", 1.0, "JVM test provider") {}

        /** A plain software AES-256 key; not hardware-backed and not Android Keystore. */
        fun newSoftwareAesKey(): SecretKey =
            KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }
}

private class FakeKeyStoreState {
    val keys: MutableMap<String, SecretKey> = mutableMapOf()

    @Volatile
    var loadException: Exception? = null

    @Volatile
    var throwOnMissingDelete: Boolean = false

    @Volatile
    var getKeyGate: FakeKeyStore.GetKeyGate? = null

    @Volatile
    var failGetKeyAfterCalls: Int? = null

    val getKeyCalls: AtomicInteger = AtomicInteger(0)

    @Volatile
    var deleteException: Exception? = null
}

private class FakeKeyStoreSpi(
    private val state: FakeKeyStoreState,
) : KeyStoreSpi() {

    override fun engineGetKey(alias: String?, password: CharArray?): Key? {
        val key = alias?.let { state.keys[it] }
        if (key != null) {
            state.failGetKeyAfterCalls?.let { limit ->
                if (state.getKeyCalls.incrementAndGet() > limit) {
                    throw java.security.ProviderException("injected getKey failure")
                }
            }
            state.getKeyGate?.pass()
        }
        return key
    }

    override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null

    override fun engineGetCertificate(alias: String?): Certificate? = null

    override fun engineGetCreationDate(alias: String?): Date? =
        if (alias != null && state.keys.containsKey(alias)) Date(0) else null

    override fun engineSetKeyEntry(
        alias: String?,
        key: Key?,
        password: CharArray?,
        chain: Array<Certificate>?,
    ) {
        if (alias != null && key is SecretKey) state.keys[alias] = key
    }

    override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<Certificate>?) = Unit

    override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) = Unit

    override fun engineDeleteEntry(alias: String?) {
        state.deleteException?.let { throw it }
        if (alias == null) return
        if (state.keys.remove(alias) == null && state.throwOnMissingDelete) {
            throw KeyStoreException("no such entry")
        }
    }

    override fun engineGetCertificateAlias(cert: Certificate?): String? = null

    override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit

    override fun engineAliases(): Enumeration<String> =
        Collections.enumeration(state.keys.keys.toList())

    override fun engineContainsAlias(alias: String?): Boolean =
        alias != null && state.keys.containsKey(alias)

    override fun engineSize(): Int = state.keys.size

    override fun engineIsKeyEntry(alias: String?): Boolean = engineContainsAlias(alias)

    override fun engineIsCertificateEntry(alias: String?): Boolean = false

    override fun engineLoad(stream: InputStream?, password: CharArray?) {
        state.loadException?.let { throw it }
    }
}
