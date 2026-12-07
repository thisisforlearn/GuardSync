package com.guardsync.keystore

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.security.ProviderException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.SecretKey

/**
 * Robolectric tests for [SecretStore]: name validation, the backup-excluded storage location,
 * file bookkeeping and (only when the environment really supports it) encrypted roundtrips.
 *
 * Robolectric 4.18.1 has no AndroidKeyStore provider, so crypto tests are guarded by
 * [KeystoreTestSupport.aesGcmRoundtripWorks] and skipped rather than faked. The non-crypto tests
 * use [KeystoreTestSupport.nonCryptoKeystore] because name validation and file bookkeeping never
 * touch the keystore.
 */
@RunWith(RobolectricTestRunner::class)
class SecretStoreRobolectricTest {

    private val context: Context = ApplicationProvider.getApplicationContext<Context>()

    @Before
    fun clearStorage() {
        File(context.noBackupFilesDir, SecretStore.SUBDIRECTORY).listFiles()?.forEach { it.delete() }
    }

    private fun newStore(): SecretStore =
        SecretStore(context, KeystoreTestSupport.nonCryptoKeystore())

    // ---------- storage location ----------

    @Test
    fun storageDirectoryIsTheBackupExcludedSubdirectory() {
        val store = newStore()

        assertEquals(
            File(context.noBackupFilesDir, SecretStore.SUBDIRECTORY),
            store.storageDirectory,
        )
        assertEquals(BackupPolicy.noBackupStorageDirectory(context), store.storageDirectory)
        assertEquals("guardsync-keystore", store.storageDirectory.name)
        assertTrue(store.storageDirectory.isDirectory)

        val noBackupPrefix = context.noBackupFilesDir.canonicalPath + File.separator
        assertTrue(store.storageDirectory.canonicalPath.startsWith(noBackupPrefix))
        // Never the backupable files dir.
        assertFalse(
            store.storageDirectory.canonicalPath.startsWith(
                context.filesDir.canonicalPath + File.separator,
            ),
        )
    }

    // ---------- name validation ----------

    private fun assertRejected(name: String) {
        val error = assertThrows(IllegalArgumentException::class.java) {
            newStore().contains(name)
        }
        assertNotNull(error.message)
    }

    @Test
    fun rejectsEmptyName() {
        assertRejected("")
    }

    @Test
    fun rejectsNameLongerThanMax() {
        assertRejected("a".repeat(SecretStore.MAX_READ_NAME_LENGTH + 1))
    }

    @Test
    fun acceptsNameAtMaxLength() {
        assertFalse(newStore().contains("a".repeat(SecretStore.MAX_NAME_LENGTH)))
    }

    @Test
    fun rejectsParentDirectoryTraversal() {
        assertRejected("..")
        assertRejected("../pairing_secret")
        assertRejected("a/../../b")
    }

    @Test
    fun rejectsEmbeddedDotDot() {
        assertRejected("pairing..secret")
    }

    @Test
    fun rejectsPathSeparators() {
        assertRejected("a/b")
        assertRejected("a\\b")
        assertRejected("/absolute")
        assertRejected("C:\\windows")
    }

    @Test
    fun rejectsUnicodeNames() {
        assertRejected("ключ")
        assertRejected("秘密")
        assertRejected("café")
        assertRejected("\uD83D\uDD11")
    }

    @Test
    fun rejectsWhitespaceAndLeadingPunctuation() {
        assertRejected("a b")
        assertRejected(" a")
        assertRejected("a\nb")
        assertRejected(".hidden")
        assertRejected("-dash")
    }

    @Test
    fun acceptsRealisticStorageNames() {
        val store = newStore()
        for (name in listOf("a", "pairing_secret", "device.id-1_A")) {
            assertFalse(name, store.contains(name))
        }
    }

    @Test
    fun getRejectsInvalidName() {
        assertThrows(IllegalArgumentException::class.java) { newStore().get("../escape") }
    }

    // ---------- file bookkeeping (no crypto) ----------

    @Test
    fun containsNamesAndRemoveTrackOnlyManagedBlobs() {
        val store = newStore()
        val dir = store.storageDirectory
        File(dir, "alpha.gsw").writeBytes(byteArrayOf(1, 2, 3))
        File(dir, "beta.gsw").writeBytes(byteArrayOf(4))
        File(dir, "notes.txt").writeText("not ours")
        File(dir, "pending.gsw.tmp").writeBytes(byteArrayOf(5))

        assertTrue(store.contains("alpha"))
        assertFalse(store.contains("notes"))
        assertFalse(store.contains("pending"))
        assertEquals(listOf("alpha", "beta"), store.names())

        assertTrue(store.remove("alpha"))
        assertFalse(store.contains("alpha"))
        assertFalse(File(dir, "alpha.gsw").exists())
        assertEquals(listOf("beta"), store.names())

        // remove is idempotent: deleting an absent blob reports success.
        assertTrue(store.remove("alpha"))
        assertTrue(store.remove("beta"))
        assertTrue(store.names().isEmpty())
    }

    @Test
    fun getReturnsNullForAbsentBlob() {
        assertNull(newStore().get("pairing_secret"))
    }

    @Test
    fun putGSK1RejectsMalformedBlobBeforeAnyKeyUse() {
        val store = newStore()
        assertThrows(IllegalArgumentException::class.java) {
            store.putGSK1("pairing_secret", ByteArray(GSK1.MIN_BLOB_LENGTH))
        }
        assertFalse(store.contains("pairing_secret"))
    }

    // ---------- key lifecycle + thread safety (software fake KeyStore) ----------

    private class SoftwareStore(
        val store: SecretStore,
        val keystore: AndroidKeystore,
        val fake: FakeKeyStore,
    )

    private fun newSoftwareStore(alias: String = SOFTWARE_STORE_ALIAS): SoftwareStore {
        val fake = FakeKeyStore().apply { putKey(alias) }
        val keystore = KeystoreTestSupport.softwareKeystore(fake, alias)
        return SoftwareStore(SecretStore(context, keystore), keystore, fake)
    }

    @Test
    fun removeAndDeleteKeyWhenEmptyDeletesTheKeyOnlyAfterTheLastSecret() {
        val software = newSoftwareStore()
        val store = software.store
        val first = "first-secret".toByteArray(Charsets.US_ASCII)
        val second = "second-secret".toByteArray(Charsets.US_ASCII)
        try {
            store.put("first", first)
            store.put("second", second)
            assertTrue(software.keystore.hasKey())

            assertTrue(store.removeAndDeleteKeyWhenEmpty("first"))
            assertFalse(store.contains("first"))
            assertTrue(
                "the key must survive while another stored secret remains",
                software.keystore.hasKey(),
            )
            val recovered = checkNotNull(store.get("second"))
            try {
                assertArrayEquals(second, recovered)
            } finally {
                GSK1.wipe(recovered)
            }

            assertTrue(store.removeAndDeleteKeyWhenEmpty("second"))
            assertTrue(store.names().isEmpty())
            assertFalse(
                "the key must be deleted with the last stored secret",
                software.keystore.hasKey(),
            )
            assertTrue(software.fake.keys.isEmpty())

            // Idempotent: absent blob and absent key must not throw.
            assertTrue(store.removeAndDeleteKeyWhenEmpty("second"))
        } finally {
            GSK1.wipe(first)
            GSK1.wipe(second)
        }
    }

    @Test
    fun removeKeepsTheWrappingKeyUnlessAskedToCleanItUp() {
        val software = newSoftwareStore()
        val secret = "only-secret".toByteArray(Charsets.US_ASCII)
        try {
            software.store.put("only", secret)
            assertTrue(software.store.remove("only"))
            assertTrue(
                "remove() must not delete the wrapping key; use removeAndDeleteKeyWhenEmpty",
                software.keystore.hasKey(),
            )
        } finally {
            GSK1.wipe(secret)
        }
    }

    @Test
    fun getMigratesLegacyV1CiphertextToV3BoundToTheRequestedName() {
        assertLegacyBlobMigrates(KeystoreTestSupport::wrapV1)
    }

    @Test
    fun getMigratesLegacyV2CiphertextToV3BoundToTheRequestedName() {
        assertLegacyBlobMigrates(KeystoreTestSupport::wrapV2)
    }

    private fun assertLegacyBlobMigrates(wrap: (SecretKey, ByteArray) -> ByteArray) {
        val alias = SOFTWARE_STORE_ALIAS
        val key = FakeKeyStore.newSoftwareAesKey()
        val fake = FakeKeyStore().apply { putKey(alias, key) }
        val store = SecretStore(context, KeystoreTestSupport.softwareKeystore(fake, alias))
        val secret = "legacy-store-secret".toByteArray(Charsets.US_ASCII)
        val legacy = wrap(key, secret)
        val file = File(store.storageDirectory, "renamed.gsw")
        try {
            file.writeBytes(legacy)
            val recovered = checkNotNull(store.get("renamed"))
            try {
                assertArrayEquals(secret, recovered)
            } finally {
                GSK1.wipe(recovered)
            }

            // A successful read rewrote the blob as v3 under the requested name.
            val migrated = file.readBytes()
            try {
                assertEquals(
                    AndroidKeystore.WRAPPED_VERSION,
                    migrated[AndroidKeystore.WRAPPED_MAGIC_BYTES.size],
                )
            } finally {
                GSK1.wipe(migrated)
            }

            // The migrated blob is name-bound: the same bytes under another name fail.
            File(store.storageDirectory, "other.gsw").writeBytes(file.readBytes())
            assertThrows(KeystoreOperationException::class.java) { store.get("other") }

            // And it still reads under its own name.
            val again = checkNotNull(store.get("renamed"))
            try {
                assertArrayEquals(secret, again)
            } finally {
                GSK1.wipe(again)
            }
        } finally {
            GSK1.wipe(legacy)
            GSK1.wipe(secret)
        }
    }

    @Test
    fun getMigratesHistoricalV2AadBuilds() {
        val alias = SOFTWARE_STORE_ALIAS
        val key = FakeKeyStore.newSoftwareAesKey()
        val fake = FakeKeyStore().apply { putKey(alias, key) }
        val store = SecretStore(context, KeystoreTestSupport.softwareKeystore(fake, alias))
        val secret = "historical-v2".toByteArray(Charsets.US_ASCII)
        val magic = byteArrayOf(0x47, 0x57, 0x4B, 0x31)
        val cases = listOf(
            // (a) magic || 2 || len || UTF8(name)
            "alpha" to magic + byteArrayOf(0x02) + byteArrayOf(0, 0, 0, 5) +
                "alpha".toByteArray(Charsets.UTF_8),
            // (b) magic || 2 || domain || len || strict UTF8(name)
            "beta" to magic + byteArrayOf(0x02, 0x01) + byteArrayOf(0, 0, 0, 4) +
                "beta".toByteArray(Charsets.UTF_8),
        )
        try {
            for ((name, aad) in cases) {
                val blob = KeystoreTestSupport.wrapWithAad(
                    key,
                    secret,
                    AndroidKeystore.WRAPPED_VERSION_V2,
                    aad,
                )
                val file = File(store.storageDirectory, "$name.gsw")
                try {
                    file.writeBytes(blob)
                    val recovered = checkNotNull(store.get(name))
                    try {
                        assertArrayEquals(secret, recovered)
                    } finally {
                        GSK1.wipe(recovered)
                    }
                    // A successful legacy read migrates to v3 under the requested name.
                    val migrated = file.readBytes()
                    try {
                        assertEquals(
                            AndroidKeystore.WRAPPED_VERSION,
                            migrated[AndroidKeystore.WRAPPED_MAGIC_BYTES.size],
                        )
                    } finally {
                        GSK1.wipe(migrated)
                    }
                } finally {
                    GSK1.wipe(blob)
                }
            }
        } finally {
            GSK1.wipe(secret)
        }
    }

    @Test
    fun putGSK1GetGSK1Roundtrip() {
        val software = newSoftwareStore()
        val blob = ByteArray(GSK1.MIN_BLOB_LENGTH).also {
            GSK1.MAGIC.copyInto(it, 0)
            it[GSK1.MAGIC_LENGTH] = GSK1.BLOB_VERSION
            it[GSK1.MAGIC_LENGTH + GSK1.BLOB_VERSION_LENGTH + GSK1.SALT_LENGTH] =
                GSK1.ENVELOPE_VERSION
        }
        try {
            software.store.putGSK1("pairing_secret", blob)
            val recovered = checkNotNull(software.store.getGSK1("pairing_secret"))
            try {
                assertArrayEquals(blob, recovered)
            } finally {
                GSK1.wipe(recovered)
            }
        } finally {
            GSK1.wipe(blob)
        }
    }

    @Test
    fun historicalNameLengthsAreReadableButNotWritable() {
        val store = newSoftwareStore().store
        val historical = "a".repeat(SecretStore.MAX_NAME_LENGTH + 1)

        assertFalse(store.contains(historical))
        assertNull(store.get(historical))
        assertTrue(store.remove(historical))

        assertThrows(IllegalArgumentException::class.java) {
            store.contains("a".repeat(SecretStore.MAX_READ_NAME_LENGTH + 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            store.put(historical, byteArrayOf(1))
        }
    }

    @Test
    fun unreliableDirectoryListingIsAnErrorAndNeverLooksEmpty() {
        val missing = File(context.noBackupFilesDir, "definitely-not-a-directory")
        assertFalse(missing.exists())
        assertThrows(KeystoreOperationException::class.java) {
            storedSecretNames(missing)
        }
    }

    @Test
    fun putWritesVersion3() {
        val software = newSoftwareStore()
        val secret = "v3-secret".toByteArray(Charsets.US_ASCII)
        try {
            software.store.put("name", secret)
            val onDisk = File(software.store.storageDirectory, "name.gsw").readBytes()
            try {
                assertEquals(
                    AndroidKeystore.WRAPPED_VERSION,
                    onDisk[AndroidKeystore.WRAPPED_MAGIC_BYTES.size],
                )
            } finally {
                GSK1.wipe(onDisk)
            }
        } finally {
            GSK1.wipe(secret)
        }
    }

    /**
     * Only the lock FILE is observable here. Real cross-process exclusion cannot be executed
     * under Robolectric: the tests run in one JVM, and FileChannel locks are held per JVM (the
     * in-process monitor already serializes threads). The delete-vs-encrypt test covers the
     * in-process coordination; true cross-process exclusion needs a second OS process.
     */
    @Test
    fun storageUsesACrossProcessLockFile() {
        val store = newStore()
        assertTrue(store.names().isEmpty())
        assertTrue(File(store.storageDirectory, SecretStore.LOCK_FILE_NAME).isFile)
    }

    @Test
    fun failedMigrationKeepsTheOldReadableBlob() {
        val alias = SOFTWARE_STORE_ALIAS
        val key = FakeKeyStore.newSoftwareAesKey()
        val fake = FakeKeyStore().apply {
            putKey(alias, key)
            failGetKeyAfterCalls = 1 // decrypt succeeds; the migration's re-encrypt fails
        }
        val store = SecretStore(context, KeystoreTestSupport.softwareKeystore(fake, alias))
        val secret = "legacy".toByteArray(Charsets.US_ASCII)
        val v1 = KeystoreTestSupport.wrapV1(key, secret)
        val file = File(store.storageDirectory, "legacy.gsw")
        try {
            file.writeBytes(v1)
            val error = assertThrows(KeystoreOperationException::class.java) {
                store.get("legacy")
            }
            assertEquals("could not load wrapping key", error.message)
            assertArrayEquals("old data must not be replaced", v1, file.readBytes())
        } finally {
            GSK1.wipe(v1)
            GSK1.wipe(secret)
        }
    }

    @Test
    fun deleteKeyCanBeRetriedAfterFailure() {
        val software = newSoftwareStore()
        software.store.put("only", byteArrayOf(1, 2, 3))
        software.fake.deleteException = ProviderException("delete failed")

        assertThrows(KeystoreOperationException::class.java) {
            software.store.removeAndDeleteKeyWhenEmpty("only")
        }
        assertFalse(software.store.contains("only"))
        assertTrue(software.keystore.hasKey())

        software.fake.deleteException = null
        assertTrue(software.store.deleteKeyWhenEmpty())
        assertFalse(software.keystore.hasKey())
    }

    @Test
    fun deleteKeyWhenEmptyRefusesWhileBlobsRemain() {
        val software = newSoftwareStore()
        software.store.put("kept", byteArrayOf(1))
        assertFalse(software.store.deleteKeyWhenEmpty())
        assertTrue(software.keystore.hasKey())
    }

    @Test
    fun putAtomicallyReplacesAnExistingBlob() {
        val software = newSoftwareStore()
        val first = "first".toByteArray(Charsets.US_ASCII)
        val second = "second".toByteArray(Charsets.US_ASCII)
        try {
            software.store.put("name", first)
            software.store.put("name", second)
            val recovered = checkNotNull(software.store.get("name"))
            try {
                assertArrayEquals(second, recovered)
            } finally {
                GSK1.wipe(recovered)
            }
            assertTrue(
                software.store.storageDirectory.listFiles().orEmpty()
                    .none { it.name.endsWith(SecretStore.TEMP_FILE_SUFFIX) },
            )
        } finally {
            GSK1.wipe(first)
            GSK1.wipe(second)
        }
    }

    @Test
    fun removingAnAbsentNameNeverDeletesTheWrappingKey() {
        val software = newSoftwareStore()
        assertTrue(software.keystore.hasKey())
        assertTrue(software.store.removeAndDeleteKeyWhenEmpty("absent"))
        assertTrue(
            "deleting an absent name must not delete the key as a side effect",
            software.keystore.hasKey(),
        )
    }

    @Test
    fun deleteWaitsForInFlightEncryptionAndKeepsTheKey() {
        val alias = SOFTWARE_STORE_ALIAS
        val fake = FakeKeyStore().apply { putKey(alias) }
        val sharedKeystore = KeystoreTestSupport.softwareKeystore(fake, alias)
        val encrypting = SecretStore(context, sharedKeystore)
        val deleting = SecretStore(context, KeystoreTestSupport.softwareKeystore(fake, alias))
        val oldSecret = "old".toByteArray(Charsets.US_ASCII)
        val newSecret = "new".toByteArray(Charsets.US_ASCII)
        try {
            encrypting.put("old", oldSecret)

            val gate = FakeKeyStore.GetKeyGate()
            fake.getKeyGate = gate
            val errors = Collections.synchronizedList(mutableListOf<Throwable>())
            val putThread = Thread {
                try {
                    encrypting.put("new", newSecret)
                } catch (t: Throwable) {
                    errors.add(t)
                }
            }
            putThread.start()
            assertTrue(
                "encryption did not reach the gate",
                gate.entered.await(5, TimeUnit.SECONDS),
            )

            val removeFinished = CountDownLatch(1)
            val removeThread = Thread {
                try {
                    deleting.removeAndDeleteKeyWhenEmpty("old")
                } catch (t: Throwable) {
                    errors.add(t)
                } finally {
                    removeFinished.countDown()
                }
            }
            removeThread.start()
            assertFalse(
                "remove must wait for the in-flight encryption",
                removeFinished.await(200, TimeUnit.MILLISECONDS),
            )

            gate.release.countDown()
            putThread.join(10_000)
            removeThread.join(10_000)
            assertFalse(putThread.isAlive)
            assertFalse(removeThread.isAlive)
            assertTrue(removeFinished.await(5, TimeUnit.SECONDS))
            assertTrue(errors.toString(), errors.isEmpty())

            assertTrue("the key must survive the in-flight encryption", sharedKeystore.hasKey())
            val recovered = checkNotNull(encrypting.get("new"))
            try {
                assertArrayEquals(newSecret, recovered)
            } finally {
                GSK1.wipe(recovered)
            }
            assertFalse(encrypting.contains("old"))
        } finally {
            GSK1.wipe(oldSecret)
            GSK1.wipe(newSecret)
        }
    }

    @Test
    fun tempFilesAreUniquePerWriteAndIgnoredByNames() {
        val store = newStore()
        val first = store.newTempFile()
        val second = store.newTempFile()
        try {
            assertNotEquals(first.canonicalPath, second.canonicalPath)
            assertEquals(store.storageDirectory, first.parentFile)
            assertEquals(store.storageDirectory, second.parentFile)
            assertTrue(first.name.endsWith(SecretStore.TEMP_FILE_SUFFIX))
            assertTrue(second.name.endsWith(SecretStore.TEMP_FILE_SUFFIX))
            assertTrue(store.names().isEmpty())
        } finally {
            first.delete()
            second.delete()
        }
    }

    @Test
    fun putLeavesNoTempFilesBehind() {
        val software = newSoftwareStore()
        software.store.put("name", byteArrayOf(1, 2, 3))
        val leftovers = software.store.storageDirectory.listFiles().orEmpty().filter {
            it.name.endsWith(SecretStore.TEMP_FILE_SUFFIX)
        }
        assertTrue(leftovers.toString(), leftovers.isEmpty())
        assertTrue(software.store.contains("name"))
    }

    @Test
    fun concurrentPutsOnTheSameStoreRemainConsistent() {
        val software = newSoftwareStore()
        val a = "secret-A".toByteArray(Charsets.US_ASCII)
        val b = "secret-B".toByteArray(Charsets.US_ASCII)
        val errors = Collections.synchronizedList(mutableListOf<Throwable>())
        val start = CountDownLatch(1)
        val threads = listOf(a, b).map { secret ->
            Thread {
                try {
                    start.await()
                    repeat(10) { software.store.put("shared", secret) }
                } catch (t: Throwable) {
                    errors.add(t)
                }
            }.apply { start() }
        }
        start.countDown()
        threads.forEach { it.join(10_000) }
        threads.forEach { assertFalse("writer thread did not finish", it.isAlive) }
        assertTrue(errors.toString(), errors.isEmpty())

        val recovered = checkNotNull(software.store.get("shared"))
        try {
            assertTrue(recovered.contentEquals(a) || recovered.contentEquals(b))
        } finally {
            GSK1.wipe(recovered)
            GSK1.wipe(a)
            GSK1.wipe(b)
        }
    }

    // ---------- crypto (skipped unless the environment has a real AndroidKeyStore) ----------

    @Test
    fun putGetRoundtripWhenKeystoreSupportsAesGcm() {
        Assume.assumeTrue(
            "no usable AndroidKeyStore AES-GCM key in this JVM environment; real Keystore is NOT covered by these tests and stays unverified without a device",
            KeystoreTestSupport.aesGcmRoundtripWorks(),
        )
        val store = SecretStore(context)
        val secret = "roundtrip-secret-0123456789".toByteArray(Charsets.US_ASCII)
        try {
            store.put("pairing_secret", secret)
            assertTrue(store.contains("pairing_secret"))

            val recovered = checkNotNull(store.get("pairing_secret"))
            try {
                assertArrayEquals(secret, recovered)
            } finally {
                GSK1.wipe(recovered)
            }
        } finally {
            store.remove("pairing_secret")
            GSK1.wipe(secret)
        }
    }

    @Test
    fun putNeverWritesPlaintextUnderNoBackupFilesDir() {
        Assume.assumeTrue(
            "no usable AndroidKeyStore AES-GCM key in this JVM environment; real Keystore is NOT covered by these tests and stays unverified without a device",
            KeystoreTestSupport.aesGcmRoundtripWorks(),
        )
        val store = SecretStore(context)
        val marker = "GUARDSYNC-PLAINTEXT-MARKER-0123456789".toByteArray(Charsets.US_ASCII)
        try {
            store.put("marker", marker)
            assertTrue(store.contains("marker"))

            // The marker really was stored (and unwrapped), not silently dropped.
            val recovered = checkNotNull(store.get("marker"))
            try {
                assertArrayEquals(marker, recovered)
            } finally {
                GSK1.wipe(recovered)
            }

            assertNull(
                "plaintext marker leaked to disk",
                findBytesUnder(context.noBackupFilesDir, marker),
            )
        } finally {
            store.remove("marker")
            GSK1.wipe(marker)
        }
    }

    /**
     * Self-check for [findBytesUnder]: it must really detect a marker written to disk, otherwise
     * the no-plaintext assertion above could pass vacuously. Runs without any keystore.
     */
    @Test
    fun plaintextScannerDetectsAMarkerOnDisk() {
        val marker = "SCANNER-SELF-CHECK-MARKER".toByteArray(Charsets.US_ASCII)
        val probe = File(context.noBackupFilesDir, "scanner-self-check.bin")
        try {
            probe.writeBytes(byteArrayOf(9, 8, 7))
            assertNull(findBytesUnder(context.noBackupFilesDir, marker))

            probe.writeBytes(byteArrayOf(1, 2, 3) + marker + byteArrayOf(4))
            assertEquals(probe, findBytesUnder(context.noBackupFilesDir, marker))
        } finally {
            probe.delete()
        }
    }

    /** Recursively scans every file byte under [root] for [needle]; returns the offending file. */
    private fun findBytesUnder(root: File, needle: ByteArray): File? {
        for (file in root.listFiles() ?: return null) {
            if (file.isDirectory) {
                findBytesUnder(file, needle)?.let { return it }
            } else if (file.isFile) {
                val bytes = file.readBytes()
                try {
                    if (containsSubsequence(bytes, needle)) return file
                } finally {
                    bytes.fill(0)
                }
            }
        }
        return null
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        for (start in 0..haystack.size - needle.size) {
            var offset = 0
            while (offset < needle.size && haystack[start + offset] == needle[offset]) offset++
            if (offset == needle.size) return true
        }
        return false
    }

    private companion object {
        const val SOFTWARE_STORE_ALIAS: String = "com.guardsync.test.store"
    }
}
