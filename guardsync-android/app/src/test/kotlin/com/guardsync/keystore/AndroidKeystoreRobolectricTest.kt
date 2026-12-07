package com.guardsync.keystore

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.security.ProviderException
import java.security.cert.CertificateException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Robolectric tests for [AndroidKeystore]: format constants, [HardwareStatus], backup policy,
 * structural blob parsing, the versioned v1/v2/v3 AAD rules, per-alias locking, generation
 * fallbacks and - through [FakeKeyStore], a plain software KeyStore - the actual AES-GCM
 * read/write paths.
 *
 * This is not a hardware test: [FakeKeyStore] is software, so nothing here claims TEE/StrongBox
 * residency or real AndroidKeyStore behaviour. Those need a device and are probed honestly by
 * [KeystoreTestSupport.aesGcmRoundtripWorks].
 */
@RunWith(RobolectricTestRunner::class)
class AndroidKeystoreRobolectricTest {

    private val context: Context = ApplicationProvider.getApplicationContext<Context>()

    // ---------- constants ----------

    @Test
    fun gsk1ConstantsMatchTheDocumentedLayout() {
        assertEquals("GSK1", GSK1.MAGIC_STRING)
        assertEquals(4, GSK1.MAGIC_LENGTH)
        assertEquals(1.toByte(), GSK1.BLOB_VERSION)
        assertEquals(1, GSK1.BLOB_VERSION_LENGTH)
        assertEquals(16, GSK1.SALT_LENGTH)
        assertEquals(1.toByte(), GSK1.ENVELOPE_VERSION)
        assertEquals(1, GSK1.ENVELOPE_VERSION_LENGTH)
        assertEquals(12, GSK1.NONCE_LENGTH)
        assertEquals(16, GSK1.TAG_LENGTH)
        assertEquals(32, GSK1.KEY_LENGTH)
        assertEquals("guardsync-keystore", GSK1.KDF_CONTEXT)

        // magic || blob version || salt || envelope version || nonce || tag
        assertEquals(
            GSK1.MAGIC_LENGTH + GSK1.BLOB_VERSION_LENGTH + GSK1.SALT_LENGTH +
                GSK1.ENVELOPE_VERSION_LENGTH + GSK1.NONCE_LENGTH + GSK1.TAG_LENGTH,
            GSK1.MIN_BLOB_LENGTH,
        )
        assertEquals(50, GSK1.MIN_BLOB_LENGTH)
    }

    @Test
    fun wrappedFormatConstantsMatchTheDocumentedLayout() {
        assertEquals("AndroidKeyStore", AndroidKeystore.KEYSTORE_PROVIDER)
        assertEquals("AES/GCM/NoPadding", AndroidKeystore.AES_TRANSFORMATION)
        assertEquals(256, AndroidKeystore.KEY_SIZE_BITS)
        assertEquals("com.guardsync.keystore.GSK1_WRAP_V1", AndroidKeystore.DEFAULT_KEY_ALIAS)

        assertEquals("GWK1", AndroidKeystore.WRAPPED_MAGIC)
        assertEquals("current writes are name-bound v3", 3.toByte(), AndroidKeystore.WRAPPED_VERSION)
        assertEquals("legacy v2 stays readable", 2.toByte(), AndroidKeystore.WRAPPED_VERSION_V2)
        assertEquals("legacy v1 stays readable", 1.toByte(), AndroidKeystore.WRAPPED_VERSION_V1)
        assertEquals(4, AndroidKeystore.AAD_NAME_LENGTH_BYTES)
        assertEquals(AndroidKeystore.AAD_NAME_ABSENT, 0.toByte())
        assertEquals(AndroidKeystore.AAD_NAME_PRESENT, 1.toByte())
        assertEquals(4, AndroidKeystore.WRAPPED_MAGIC_BYTES.size)
        assertArrayEquals(
            "GWK1".toByteArray(Charsets.US_ASCII),
            AndroidKeystore.WRAPPED_MAGIC_BYTES,
        )

        assertEquals(12, AndroidKeystore.GCM_IV_LENGTH_BYTES)
        assertEquals(16, AndroidKeystore.GCM_TAG_LENGTH_BYTES)
        assertEquals(128, AndroidKeystore.GCM_TAG_LENGTH_BITS)
        assertEquals(
            AndroidKeystore.GCM_TAG_LENGTH_BYTES * 8,
            AndroidKeystore.GCM_TAG_LENGTH_BITS,
        )

        // magic || version || IV (identical layout for every version)
        assertEquals(
            AndroidKeystore.WRAPPED_MAGIC_BYTES.size + 1 + AndroidKeystore.GCM_IV_LENGTH_BYTES,
            AndroidKeystore.WRAPPED_HEADER_LENGTH,
        )
        // WRAPPED_AAD is the legacy v1 AAD, never the v3 (name-bound) one.
        assertArrayEquals(GOLDEN_V1_AAD, AndroidKeystore.WRAPPED_AAD)

        // Outer and inner formats must never be mistaken for each other.
        assertNotEquals(GSK1.MAGIC_STRING, AndroidKeystore.WRAPPED_MAGIC)
        assertFalse(
            GSK1.isGSK1(
                AndroidKeystore.WRAPPED_MAGIC_BYTES + ByteArray(GSK1.MIN_BLOB_LENGTH),
            ),
        )
    }

    @Test
    fun mutableFormatArraysAreDefensiveCopies() {
        val magic = AndroidKeystore.WRAPPED_MAGIC_BYTES
        magic.fill(0)
        assertArrayEquals("GWK1".toByteArray(Charsets.US_ASCII), AndroidKeystore.WRAPPED_MAGIC_BYTES)

        val aad = AndroidKeystore.WRAPPED_AAD
        aad.fill(0)
        assertArrayEquals(GOLDEN_V1_AAD, AndroidKeystore.WRAPPED_AAD)

        // The AEAD still works after a caller tried to corrupt the constants.
        val keystore = softwareKeystore()
        val wrapped = keystore.encrypt(byteArrayOf(1, 2, 3), "name")
        try {
            val recovered = keystore.decrypt(wrapped, "name")
            try {
                assertArrayEquals(byteArrayOf(1, 2, 3), recovered)
            } finally {
                GSK1.wipe(recovered)
            }
        } finally {
            GSK1.wipe(wrapped)
        }
    }

    // ---------- AAD: versioned legacy vs current name binding ----------

    @Test
    fun goldenLegacyAadsAreStable() {
        // Hardcoded bytes, deliberately NOT derived from production constants: a regression in
        // aadFor() cannot make these expected values change with it.
        assertArrayEquals(
            byteArrayOf(0x47, 0x57, 0x4B, 0x31, 0x01),
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V1, "ignored"),
        )
        assertArrayEquals(
            byteArrayOf(0x47, 0x57, 0x4B, 0x31, 0x02),
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V2, "ignored"),
        )
        assertArrayEquals(GOLDEN_V1_AAD, AndroidKeystore.WRAPPED_AAD)
    }

    @Test
    fun v3AadBindsTheStorageNameWithADomainByteAndLengthPrefix() {
        val alpha = AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "alpha")
        val beta = AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "beta")
        val anonymous = AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, null)

        assertFalse("different names must not share AAD", alpha.contentEquals(beta))
        assertFalse(alpha.contentEquals(anonymous))
        assertArrayEquals(
            AndroidKeystore.WRAPPED_MAGIC_BYTES +
                byteArrayOf(
                    AndroidKeystore.WRAPPED_VERSION,
                    AndroidKeystore.AAD_NAME_PRESENT,
                ) +
                byteArrayOf(0, 0, 0, 5) +
                "alpha".toByteArray(Charsets.UTF_8),
            alpha,
        )
        assertArrayEquals(
            AndroidKeystore.WRAPPED_MAGIC_BYTES +
                byteArrayOf(
                    AndroidKeystore.WRAPPED_VERSION,
                    AndroidKeystore.AAD_NAME_ABSENT,
                ) +
                byteArrayOf(0, 0, 0, 0),
            anonymous,
        )
    }

    @Test
    fun v3AadDistinguishesNullFromEmptyName() {
        assertFalse(
            "null and the empty name must not collide",
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, null)
                .contentEquals(AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "")),
        )
    }

    @Test
    fun v3AadRejectsMalformedUtf16InsteadOfReplacing() {
        for (malformed in listOf("\uD800", "\uDC00", "a\uD800b", "\uDC00\uD800")) {
            assertThrows(
                "malformed name must be rejected: ${malformed.length} chars",
                IllegalArgumentException::class.java,
            ) {
                AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, malformed)
            }
        }
    }

    @Test
    fun v3AadAcceptsWellFormedUnicode() {
        // U+1F511 KEY, encoded as the surrogate pair D83D DD11 -> 4 UTF-8 bytes.
        val emoji = AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "\uD83D\uDD11")
        assertArrayEquals(
            byteArrayOf(0xF0.toByte(), 0x9F.toByte(), 0x94.toByte(), 0x91.toByte()),
            emoji.copyOfRange(emoji.size - 4, emoji.size),
        )
        // Valid non-ASCII names must keep working.
        AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "ключ")
        AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "秘密")
    }

    @Test
    fun legacyAadsAreNameIndependent() {
        assertArrayEquals(
            "v1 has no name binding; this is the documented legacy weakness",
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V1, "alpha"),
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V1, "beta"),
        )
        assertArrayEquals(
            "v2 has no name binding either",
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V2, "alpha"),
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V2, "beta"),
        )
    }

    @Test
    fun parseAcceptsV1V2AndV3Headers() {
        val v1 = wrappedBlob(version = AndroidKeystore.WRAPPED_VERSION_V1)
        val v2 = wrappedBlob(version = AndroidKeystore.WRAPPED_VERSION_V2)
        val v3 = wrappedBlob(version = AndroidKeystore.WRAPPED_VERSION)

        assertEquals(1.toByte(), AndroidKeystore.parseWrapped(v1, "name").version)
        assertEquals(2.toByte(), AndroidKeystore.parseWrapped(v2, "name").version)
        assertEquals(3.toByte(), AndroidKeystore.parseWrapped(v3, "name").version)
        assertArrayEquals(
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "name"),
            AndroidKeystore.parseWrapped(v3, "name").aad,
        )
        // A v3 blob read without a name parses as the absent-name domain; a mismatch is then
        // rejected by the AEAD tag, never silently accepted.
        assertArrayEquals(
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, null),
            AndroidKeystore.parseWrapped(v3, null).aad,
        )
        assertEquals(1.toByte(), AndroidKeystore.wrappedVersion(v1))
        assertEquals(2.toByte(), AndroidKeystore.wrappedVersion(v2))
        assertEquals(3.toByte(), AndroidKeystore.wrappedVersion(v3))
    }

    // ---------- golden legacy blobs ----------

    @Test
    fun goldenLegacyBlobsStillDecrypt() {
        val alias = TEST_ALIAS
        val fake = FakeKeyStore().apply {
            putKey(alias, SecretKeySpec(GOLDEN_KEY_BYTES, "AES"))
        }
        val keystore = AndroidKeystore(alias, preferStrongBox = false, keyStore = fake)
        for (version in listOf(AndroidKeystore.WRAPPED_VERSION_V1, AndroidKeystore.WRAPPED_VERSION_V2)) {
            val aad = if (version == AndroidKeystore.WRAPPED_VERSION_V1) {
                GOLDEN_V1_AAD
            } else {
                GOLDEN_V2_AAD
            }
            val blob = goldenWrapped(version, aad)
            try {
                val recovered = keystore.decrypt(blob, "any-name")
                try {
                    assertArrayEquals(GOLDEN_PLAINTEXT, recovered)
                } finally {
                    GSK1.wipe(recovered)
                }
            } finally {
                GSK1.wipe(blob)
            }
        }
    }

    @Test
    fun versionByteFlipIsRejected() {
        val keystore = softwareKeystore()
        val wrapped = keystore.encrypt(byteArrayOf(1, 2, 3), "name")
        try {
            for (other in listOf(
                AndroidKeystore.WRAPPED_VERSION_V1,
                AndroidKeystore.WRAPPED_VERSION_V2,
            )) {
                val flipped = wrapped.copyOf()
                try {
                    flipped[AndroidKeystore.WRAPPED_MAGIC_BYTES.size] = other
                    assertThrows(KeystoreOperationException::class.java) {
                        keystore.decrypt(flipped, "name")
                    }
                } finally {
                    GSK1.wipe(flipped)
                }
            }
        } finally {
            GSK1.wipe(wrapped)
        }

        // A golden v2 blob relabelled as v3 must not decrypt through the v3 AAD.
        val alias = TEST_ALIAS
        val fake = FakeKeyStore().apply {
            putKey(alias, SecretKeySpec(GOLDEN_KEY_BYTES, "AES"))
        }
        val golden = goldenWrapped(AndroidKeystore.WRAPPED_VERSION_V2, GOLDEN_V2_AAD)
        try {
            golden[AndroidKeystore.WRAPPED_MAGIC_BYTES.size] = AndroidKeystore.WRAPPED_VERSION
            assertThrows(KeystoreOperationException::class.java) {
                AndroidKeystore(alias, preferStrongBox = false, keyStore = fake)
                    .decrypt(golden, "name")
            }
        } finally {
            GSK1.wipe(golden)
        }
    }

    // ---------- historical v2 AAD generations ----------

    @Test
    fun v2ReadCandidatesIncludeHistoricalLayoutsButV3NeverFallsBack() {
        val v2 = AndroidKeystore.aadCandidatesForRead(
            AndroidKeystore.WRAPPED_VERSION_V2,
            "alpha",
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION_V2, "alpha"),
        )
        assertEquals(3, v2.size)
        assertArrayEquals(GOLDEN_V2_AAD, v2[0])
        assertArrayEquals(GOLDEN_V2_NAMED_AAD, v2[1])
        assertArrayEquals(GOLDEN_V2_DOMAIN_AAD, v2[2])

        val v3 = AndroidKeystore.aadCandidatesForRead(
            AndroidKeystore.WRAPPED_VERSION,
            "alpha",
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "alpha"),
        )
        assertEquals("v3 must have exactly one AAD candidate", 1, v3.size)
        assertArrayEquals(
            AndroidKeystore.aadFor(AndroidKeystore.WRAPPED_VERSION, "alpha"),
            v3[0],
        )
    }

    @Test
    fun historicalV2AadGenerationsRemainReadable() {
        val alias = TEST_ALIAS
        val key = SecretKeySpec(GOLDEN_KEY_BYTES, "AES")
        val fake = FakeKeyStore().apply { putKey(alias, key) }
        val keystore = AndroidKeystore(alias, preferStrongBox = false, keyStore = fake)
        val plaintext = "HISTORICAL-V2".toByteArray(Charsets.US_ASCII)
        try {
            for (aad in listOf(GOLDEN_V2_NAMED_AAD, GOLDEN_V2_DOMAIN_AAD)) {
                val blob = KeystoreTestSupport.wrapWithAad(
                    key,
                    plaintext,
                    AndroidKeystore.WRAPPED_VERSION_V2,
                    aad,
                )
                try {
                    val recovered = keystore.decrypt(blob, "alpha")
                    try {
                        assertArrayEquals(plaintext, recovered)
                    } finally {
                        GSK1.wipe(recovered)
                    }
                } finally {
                    GSK1.wipe(blob)
                }
            }
        } finally {
            GSK1.wipe(plaintext)
        }
    }

    @Test
    fun historicalV2NamedAadUsesItsReplacementEncoder() {
        // \uD800 is malformed UTF-16; the historical encoder wrote '?' (0x3F).
        val name = "\uD800"
        val aad = GOLDEN_MAGIC + byteArrayOf(0x02) + byteArrayOf(0, 0, 0, 1) + byteArrayOf(0x3F)
        val key = SecretKeySpec(GOLDEN_KEY_BYTES, "AES")
        val fake = FakeKeyStore().apply { putKey(TEST_ALIAS, key) }
        val blob = KeystoreTestSupport.wrapWithAad(
            key,
            "x".toByteArray(Charsets.US_ASCII),
            AndroidKeystore.WRAPPED_VERSION_V2,
            aad,
        )
        try {
            val recovered =
                AndroidKeystore(TEST_ALIAS, preferStrongBox = false, keyStore = fake)
                    .decrypt(blob, name)
            try {
                assertArrayEquals("x".toByteArray(Charsets.US_ASCII), recovered)
            } finally {
                GSK1.wipe(recovered)
            }
        } finally {
            GSK1.wipe(blob)
        }
    }

    // ---------- HardwareStatus / KeyInfo mapping ----------

    @Test
    fun onlyTeeAndStrongBoxCountAsHardwareBacked() {
        assertTrue(HardwareStatus.TrustedEnvironment.isHardwareBacked())
        assertTrue(HardwareStatus.StrongBox.isHardwareBacked())
        assertFalse(HardwareStatus.Software.isHardwareBacked())
        assertFalse(HardwareStatus.Unavailable.isHardwareBacked())
        assertFalse(HardwareStatus.Unknown.isHardwareBacked())
    }

    @Test
    fun keyInfoSecurityLevelMappingIsExplicit() {
        val api31 = Build.VERSION_CODES.S
        assertEquals(
            HardwareStatus.StrongBox,
            hardwareStatusFor(api31, KeyProperties.SECURITY_LEVEL_STRONGBOX, true),
        )
        assertEquals(
            HardwareStatus.TrustedEnvironment,
            hardwareStatusFor(api31, KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, true),
        )
        assertEquals(
            HardwareStatus.Software,
            hardwareStatusFor(api31, KeyProperties.SECURITY_LEVEL_SOFTWARE, false),
        )
        assertEquals(HardwareStatus.Unknown, hardwareStatusFor(api31, 12345, true))

        // Before API 31 only isInsideSecureHardware exists.
        assertEquals(HardwareStatus.TrustedEnvironment, hardwareStatusFor(30, null, true))
        assertEquals(HardwareStatus.Software, hardwareStatusFor(30, null, false))
    }

    // ---------- key hardening (M1 / item 9 / item 12) ----------

    @Test
    fun keyHardeningRequiresUnlockedDeviceOnlyFromApi28AndNeverUserAuth() {
        val api27 = keyHardeningFor(27, strongBox = true)
        assertFalse(api27.unlockedDeviceRequired)
        assertFalse(api27.strongBoxRequested)
        assertFalse(api27.userAuthenticationRequired)

        val api28 = keyHardeningFor(28, strongBox = true)
        assertTrue(api28.unlockedDeviceRequired)
        assertTrue(api28.strongBoxRequested)
        assertFalse("must not break background vault use", api28.userAuthenticationRequired)

        val api35NoStrongBox = keyHardeningFor(35, strongBox = false)
        assertTrue(api35NoStrongBox.unlockedDeviceRequired)
        assertFalse(api35NoStrongBox.strongBoxRequested)
        assertFalse(api35NoStrongBox.userAuthenticationRequired)
    }

    @Test
    fun lockedDeviceParameterFallbackReportsTheDowngradeHonestly() {
        val fake = FakeKeyStore()
        val attempts = Collections.synchronizedList(mutableListOf<Pair<Boolean, Boolean>>())
        val keystore = softwareKeystore(
            fake = fake,
            generator = { strongBox, unlocked ->
                attempts.add(strongBox to unlocked)
                if (unlocked) throw ProviderException("unlocked-device not supported")
                FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
            },
        )

        val wrapped = keystore.encrypt(byteArrayOf(1, 2, 3))
        try {
            assertEquals(LockedDeviceProtection.Unsupported, keystore.lockedDeviceProtection)
            assertEquals(
                KeyGenerationDowngrade.LockedDeviceUnsupported,
                keystore.keyGenerationDowngrade,
            )
            assertEquals(listOf(false to true, false to false), attempts)
            GSK1.wipe(keystore.decrypt(wrapped))
        } finally {
            GSK1.wipe(wrapped)
        }
    }

    @Test
    fun lockedDeviceProtectionIsEnforcedWhenAccepted() {
        val fake = FakeKeyStore()
        val keystore = softwareKeystore(
            fake = fake,
            generator = { _, unlocked ->
                assertTrue(unlocked)
                FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
            },
        )
        keystore.encrypt(byteArrayOf(1))
        assertEquals(LockedDeviceProtection.Enforced, keystore.lockedDeviceProtection)
        assertEquals(KeyGenerationDowngrade.None, keystore.keyGenerationDowngrade)
    }

    @Test
    fun bothDowngradesAreRecorded() {
        val fake = FakeKeyStore()
        val keystore = softwareKeystore(
            fake = fake,
            preferStrongBox = true,
            generator = { strongBox, unlocked ->
                if (strongBox || unlocked) throw ProviderException("unsupported")
                FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
            },
        )
        keystore.encrypt(byteArrayOf(1))
        assertEquals(LockedDeviceProtection.Unsupported, keystore.lockedDeviceProtection)
        assertEquals(
            KeyGenerationDowngrade.StrongBoxAndLockedDevice,
            keystore.keyGenerationDowngrade,
        )
    }

    @Test
    fun generationReportResetsWhenAnExistingKeyIsLoaded() {
        val fake = FakeKeyStore()
        val keystore = softwareKeystore(
            fake = fake,
            generator = { _, _ ->
                FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
            },
        )
        val wrapped = keystore.encrypt(byteArrayOf(1))
        try {
            assertEquals(LockedDeviceProtection.Enforced, keystore.lockedDeviceProtection)
            GSK1.wipe(keystore.decrypt(wrapped))
            assertEquals(LockedDeviceProtection.Unknown, keystore.lockedDeviceProtection)
            assertEquals(KeyGenerationDowngrade.Unknown, keystore.keyGenerationDowngrade)
        } finally {
            GSK1.wipe(wrapped)
        }
    }

    // ---------- StrongBox fallback (item 11) ----------

    @Test
    fun strongBoxFailureFallsBackToAUsableKey() {
        val fake = FakeKeyStore()
        val attempts = Collections.synchronizedList(mutableListOf<Pair<Boolean, Boolean>>())
        val keystore = softwareKeystore(
            fake = fake,
            preferStrongBox = true,
            generator = { strongBox, unlocked ->
                attempts.add(strongBox to unlocked)
                if (strongBox) throw ProviderException("no strongbox")
                FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
            },
        )

        val wrapped = keystore.encrypt(byteArrayOf(1, 2, 3))
        try {
            // Assert before decrypt: loading the key resets the per-generation report.
            // Locked-device protection is kept ahead of StrongBox.
            assertEquals(listOf(true to true, false to true), attempts)
            assertEquals(LockedDeviceProtection.Enforced, keystore.lockedDeviceProtection)
            assertEquals(KeyGenerationDowngrade.StrongBoxUnavailable, keystore.keyGenerationDowngrade)

            val recovered = keystore.decrypt(wrapped)
            try {
                assertArrayEquals(byteArrayOf(1, 2, 3), recovered)
            } finally {
                GSK1.wipe(recovered)
            }
        } finally {
            GSK1.wipe(wrapped)
        }
    }

    @Test
    fun allGenerationAttemptsFailSurfacesAWrappedError() {
        val keystore = softwareKeystore(
            fake = FakeKeyStore(),
            preferStrongBox = true,
            generator = { _, _ -> throw ProviderException("always fails") },
        )
        val error = assertThrows(KeystoreOperationException::class.java) {
            keystore.encrypt(byteArrayOf(1))
        }
        assertEquals("could not create wrapping key", error.message)
        assertEquals(LockedDeviceProtection.Unknown, keystore.lockedDeviceProtection)
    }

    @Test
    fun rawRuntimeExceptionFromGenerationIsWrapped() {
        val keystore = softwareKeystore(
            fake = FakeKeyStore(),
            generator = { _, _ -> throw IllegalStateException("raw runtime failure") },
        )
        val error = assertThrows(KeystoreOperationException::class.java) {
            keystore.encrypt(byteArrayOf(1))
        }
        assertEquals("could not create wrapping key", error.message)
        assertTrue(error.cause is IllegalStateException)
    }

    // ---------- per-alias locking + never regenerating ----------

    @Test
    fun aliasLockIsSharedPerAlias() {
        assertSame(AndroidKeystore.aliasLock("alias.one"), AndroidKeystore.aliasLock("alias.one"))
        assertNotSame(AndroidKeystore.aliasLock("alias.one"), AndroidKeystore.aliasLock("alias.two"))
    }

    @Test
    fun existingKeyIsNeverRegenerated() {
        val fake = FakeKeyStore().apply { putKey(TEST_ALIAS) }
        val calls = AtomicInteger(0)
        val keystore = softwareKeystore(
            fake = fake,
            generator = { _, _ ->
                calls.incrementAndGet()
                FakeKeyStore.newSoftwareAesKey()
            },
        )

        val wrapped = keystore.encrypt(byteArrayOf(1))
        GSK1.wipe(keystore.decrypt(wrapped))
        GSK1.wipe(wrapped)

        assertEquals("an existing alias must never be replaced", 0, calls.get())
        assertEquals(LockedDeviceProtection.Unknown, keystore.lockedDeviceProtection)
    }

    @Test
    fun concurrentKeyGenerationAcrossInstancesCreatesExactlyOneKey() {
        val fake = FakeKeyStore()
        val generated = AtomicInteger(0)
        val entered = CountDownLatch(1)
        val secondEntered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val generator: (Boolean, Boolean) -> SecretKey = { _, _ ->
            if (generated.incrementAndGet() == 2) secondEntered.countDown()
            entered.countDown()
            release.await(5, TimeUnit.SECONDS)
            FakeKeyStore.newSoftwareAesKey().also { fake.putKey(TEST_ALIAS, it) }
        }
        val first = softwareKeystore(fake = fake, generator = generator)
        val second = softwareKeystore(fake = fake, generator = generator)

        val start = CountDownLatch(1)
        val errors = Collections.synchronizedList(mutableListOf<Throwable>())
        val threads = listOf(first, second).map { keystore ->
            Thread {
                try {
                    start.await()
                    val wrapped = keystore.encrypt(byteArrayOf(1, 2, 3))
                    try {
                        GSK1.wipe(keystore.decrypt(wrapped))
                    } finally {
                        GSK1.wipe(wrapped)
                    }
                } catch (t: Throwable) {
                    errors.add(t)
                }
            }.apply { start() }
        }
        start.countDown()
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        assertFalse(
            "the second instance entered generation despite the shared alias lock",
            secondEntered.await(300, TimeUnit.MILLISECONDS),
        )
        release.countDown()
        threads.forEach { it.join(10_000) }
        threads.forEach { assertFalse("crypto thread did not finish", it.isAlive) }

        assertTrue(errors.toString(), errors.isEmpty())
        assertEquals("two instances must not generate two keys", 1, generated.get())
    }

    // ---------- API-level strategy (lint-friendly explicit checks) ----------

    /**
     * Branch selection only: Robolectric's `ShadowOs` does not shadow `rename(2)`, so the native
     * API-24 rename cannot be executed on the JVM. This proves the SDK gate, not the syscall.
     */
    @Test
    @Config(sdk = [24])
    fun api24UsesTheOsRenamePath() {
        assertEquals(RenameStrategy.OS_RENAME, renameStrategyFor(24))
    }

    @Test
    @Config(sdk = [26])
    fun api26UsesTheNioAtomicMovePath() {
        assertEquals(RenameStrategy.NIO_ATOMIC_MOVE, renameStrategyFor(26))
    }

    // ---------- backup policy ----------

    @Test
    fun manifestDisablesApplicationBackup() {
        assertTrue(
            "AndroidManifest must keep android:allowBackup=\"false\"",
            BackupPolicy.isApplicationBackupDisabled(context),
        )
        assertEquals(
            0,
            context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP,
        )
        assertFalse(BackupPolicy.REQUIRED_ALLOW_BACKUP)
        assertFalse(BackupPolicy.REQUIRED_FULL_BACKUP_CONTENT)
    }

    @Test
    fun noBackupStorageDirectoryIsUnderNoBackupFilesDir() {
        val dir = BackupPolicy.noBackupStorageDirectory(context)
        assertEquals(File(context.noBackupFilesDir, SecretStore.SUBDIRECTORY), dir)
        assertEquals("guardsync-keystore", dir.name)
    }

    // ---------- malformed wrapped blobs are rejected before key use ----------

    private fun wrappedBlob(
        magic: ByteArray = AndroidKeystore.WRAPPED_MAGIC_BYTES,
        version: Byte = AndroidKeystore.WRAPPED_VERSION,
        size: Int = AndroidKeystore.WRAPPED_HEADER_LENGTH + AndroidKeystore.GCM_TAG_LENGTH_BYTES,
    ): ByteArray = ByteArray(size).also { out ->
        magic.copyInto(out, 0)
        out[magic.size] = version
    }

    @Test
    fun rejectsWrappedBlobShorterThanHeaderAndTag() {
        val keystore = KeystoreTestSupport.nonCryptoKeystore()
        val largestTooShort =
            AndroidKeystore.WRAPPED_HEADER_LENGTH + AndroidKeystore.GCM_TAG_LENGTH_BYTES - 1
        for (size in 0..largestTooShort) {
            val error = assertThrows(MalformedWrappedBlobException::class.java) {
                keystore.decrypt(ByteArray(size))
            }
            assertEquals("wrapped blob too short", error.message)
        }
    }

    @Test
    fun rejectsBadWrappedMagicBeforeKeyUse() {
        val keystore = KeystoreTestSupport.nonCryptoKeystore()

        val zeroMagic = ByteArray(
            AndroidKeystore.WRAPPED_HEADER_LENGTH + AndroidKeystore.GCM_TAG_LENGTH_BYTES,
        )
        assertEquals(
            "bad wrapped magic",
            assertThrows(MalformedWrappedBlobException::class.java) {
                keystore.decrypt(zeroMagic)
            }.message,
        )

        // An inner GSK1 header is not a valid wrapped blob either.
        val gsk1Magic = wrappedBlob(magic = GSK1.MAGIC)
        assertEquals(
            "bad wrapped magic",
            assertThrows(MalformedWrappedBlobException::class.java) {
                keystore.decrypt(gsk1Magic)
            }.message,
        )
    }

    @Test
    fun rejectsUnsupportedWrappedVersionBeforeKeyUse() {
        val keystore = KeystoreTestSupport.nonCryptoKeystore()
        val blob = wrappedBlob(version = (AndroidKeystore.WRAPPED_VERSION + 1).toByte())

        val error = assertThrows(MalformedWrappedBlobException::class.java) {
            keystore.decrypt(blob)
        }
        assertEquals("unsupported wrapped version", error.message)
    }

    @Test
    fun decryptGSK1RejectsMalformedWrapperBeforeKeyUse() {
        val keystore = KeystoreTestSupport.nonCryptoKeystore()
        val error = assertThrows(MalformedWrappedBlobException::class.java) {
            keystore.decryptGSK1(ByteArray(4))
        }
        assertEquals("wrapped blob too short", error.message)
    }

    @Test
    fun encryptGSK1RejectsNonGSK1BeforeKeyUse() {
        val keystore = KeystoreTestSupport.nonCryptoKeystore()
        val error = assertThrows(IllegalArgumentException::class.java) {
            keystore.encryptGSK1(ByteArray(GSK1.MIN_BLOB_LENGTH))
        }
        assertEquals("not a GSK1 v1 blob (bad magic/version/length)", error.message)
    }

    // ---------- real AES-GCM paths over a software fake KeyStore ----------

    private fun softwareKeystore(
        fake: FakeKeyStore = FakeKeyStore().apply { putKey(TEST_ALIAS) },
        alias: String = TEST_ALIAS,
        preferStrongBox: Boolean = false,
        generator: ((Boolean, Boolean) -> SecretKey)? = null,
    ): AndroidKeystore = AndroidKeystore(alias, preferStrongBox, fake, generator)

    @Test
    fun v3RoundtripBindsTheStorageName() {
        val keystore = softwareKeystore()
        val secret = "v3-name-bound-secret".toByteArray(Charsets.US_ASCII)
        val wrapped = keystore.encrypt(secret, "pairing_secret")
        try {
            assertEquals(
                AndroidKeystore.WRAPPED_VERSION,
                wrapped[AndroidKeystore.WRAPPED_MAGIC_BYTES.size],
            )
            val recovered = keystore.decrypt(wrapped, "pairing_secret")
            try {
                assertArrayEquals(secret, recovered)
            } finally {
                GSK1.wipe(recovered)
            }

            // Same bytes under a different name fail the AEAD tag, not silently decrypt.
            val error = assertThrows(KeystoreOperationException::class.java) {
                keystore.decrypt(wrapped, "other_name")
            }
            assertEquals("decrypt failed", error.message)
            assertFalse(error.message.orEmpty().contains("v3-name-bound-secret"))
        } finally {
            GSK1.wipe(wrapped)
            GSK1.wipe(secret)
        }
    }

    @Test
    fun legacyBlobsRemainReadableForMigrationAndIgnoreTheName() {
        val alias = TEST_ALIAS
        val key = FakeKeyStore.newSoftwareAesKey()
        val fake = FakeKeyStore().apply { putKey(alias, key) }
        val keystore = KeystoreTestSupport.softwareKeystore(fake, alias)
        val secret = "legacy-secret".toByteArray(Charsets.US_ASCII)
        val blobs = listOf(
            KeystoreTestSupport.wrapV1(key, secret),
            KeystoreTestSupport.wrapV2(key, secret),
        )
        try {
            for (blob in blobs) {
                for (name in listOf("pairing_secret", "renamed_secret")) {
                    val recovered = keystore.decrypt(blob, name)
                    try {
                        assertArrayEquals(secret, recovered)
                    } finally {
                        GSK1.wipe(recovered)
                    }
                }
                val recoveredAnonymous = keystore.decrypt(blob)
                try {
                    assertArrayEquals(secret, recoveredAnonymous)
                } finally {
                    GSK1.wipe(recoveredAnonymous)
                }
            }
        } finally {
            blobs.forEach { GSK1.wipe(it) }
            GSK1.wipe(secret)
        }
    }

    @Test
    fun decryptNeverCreatesAKey() {
        val alias = TEST_ALIAS
        val fake = FakeKeyStore() // no key: decryption must not generate one
        val keystore = KeystoreTestSupport.softwareKeystore(fake, alias)

        val error = assertThrows(WrappingKeyMissingException::class.java) {
            keystore.decrypt(wrappedBlob(version = AndroidKeystore.WRAPPED_VERSION), "pairing_secret")
        }
        assertEquals("wrapping key missing", error.message)
        assertTrue(fake.keys.isEmpty())
        assertFalse(keystore.hasKey())

        // Legacy blobs get the same treatment: no silent key creation.
        assertThrows(WrappingKeyMissingException::class.java) {
            keystore.decrypt(wrappedBlob(version = AndroidKeystore.WRAPPED_VERSION_V2), "pairing_secret")
        }
        assertTrue(fake.keys.isEmpty())
    }

    @Test
    fun deleteKeyIsIdempotentEvenIfTheProviderThrowsOnMissingEntry() {
        val alias = TEST_ALIAS
        val fake = FakeKeyStore().apply {
            putKey(alias)
            throwOnMissingDelete = true
        }
        val keystore = KeystoreTestSupport.softwareKeystore(fake, alias)

        assertTrue(keystore.hasKey())
        keystore.deleteKey()
        assertFalse(keystore.hasKey())
        assertTrue(fake.keys.isEmpty())
        // Must not reach the provider's missing-entry error.
        keystore.deleteKey()
    }

    @Test
    fun keystoreLoadFailuresAreReportedNotThrownRaw() {
        val ioFailure = FakeKeyStore().apply { loadException = IOException("load boom") }
        val keystore = KeystoreTestSupport.softwareKeystore(ioFailure)

        val hasKeyError = assertThrows(KeystoreOperationException::class.java) {
            keystore.hasKey()
        }
        assertEquals("could not read Android Keystore", hasKeyError.message)
        assertEquals(HardwareStatus.Unavailable, keystore.hardwareStatus())

        val encryptError = assertThrows(KeystoreOperationException::class.java) {
            keystore.encrypt(byteArrayOf(1, 2, 3))
        }
        assertEquals("could not load wrapping key", encryptError.message)

        val decryptError = assertThrows(KeystoreOperationException::class.java) {
            keystore.decrypt(wrappedBlob(), "pairing_secret")
        }
        assertEquals("could not load wrapping key", decryptError.message)

        val certFailure = FakeKeyStore().apply { loadException = CertificateException("cert boom") }
        val certKeystore = KeystoreTestSupport.softwareKeystore(certFailure)
        assertThrows(KeystoreOperationException::class.java) { certKeystore.hasKey() }
        assertEquals(HardwareStatus.Unavailable, certKeystore.hardwareStatus())
    }

    @Test
    fun constructorWrapsKeystoreFailure() {
        // Robolectric has no AndroidKeyStore provider; the public constructor must report a
        // KeystoreOperationException instead of a raw provider exception.
        val error = assertThrows(KeystoreOperationException::class.java) { AndroidKeystore() }
        assertEquals("could not load Android Keystore", error.message)
    }

    private fun goldenWrapped(version: Byte, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AndroidKeystore.AES_TRANSFORMATION)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(GOLDEN_KEY_BYTES, "AES"),
            GCMParameterSpec(AndroidKeystore.GCM_TAG_LENGTH_BITS, GOLDEN_IV),
        )
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(GOLDEN_PLAINTEXT)
        return AndroidKeystore.WRAPPED_MAGIC_BYTES +
            byteArrayOf(version) +
            GOLDEN_IV +
            ciphertext
    }

    private companion object {
        const val TEST_ALIAS: String = "com.guardsync.test.keystore"

        val GOLDEN_MAGIC: ByteArray = byteArrayOf(0x47, 0x57, 0x4B, 0x31)
        val GOLDEN_V1_AAD: ByteArray = byteArrayOf(0x47, 0x57, 0x4B, 0x31, 0x01)
        val GOLDEN_V2_AAD: ByteArray = byteArrayOf(0x47, 0x57, 0x4B, 0x31, 0x02)
        val GOLDEN_V2_NAMED_AAD: ByteArray =
            GOLDEN_MAGIC + byteArrayOf(0x02) + byteArrayOf(0, 0, 0, 5) + "alpha".toByteArray(Charsets.UTF_8)
        val GOLDEN_V2_DOMAIN_AAD: ByteArray =
            GOLDEN_MAGIC + byteArrayOf(0x02, 0x01) + byteArrayOf(0, 0, 0, 5) +
                "alpha".toByteArray(Charsets.UTF_8)
        val GOLDEN_KEY_BYTES: ByteArray = ByteArray(32) { (0x10 + it).toByte() }
        val GOLDEN_IV: ByteArray = ByteArray(12) { (0xA0 + it).toByte() }
        val GOLDEN_PLAINTEXT: ByteArray = "GUARDSYNC-GOLDEN".toByteArray(Charsets.US_ASCII)
    }
}
