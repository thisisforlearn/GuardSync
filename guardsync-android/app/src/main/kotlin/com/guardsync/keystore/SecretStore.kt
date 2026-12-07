package com.guardsync.keystore

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.system.ErrnoException
import android.system.Os
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap

/*
 * GuardSync encrypted secret store (Android).
 *
 * Persists ONLY Android-Keystore-wrapped ciphertext produced by [AndroidKeystore]; plaintext and
 * clear secrets are never written, never cached to disk, never logged. No `SharedPreferences`.
 *
 * Storage location: `Context.getNoBackupFilesDir()/guardsync-keystore/` (app-private AND excluded
 * from Android backup / device transfer), files `name + ".gsw"`, atomic replace (unique temp file
 * per write + `rename(2)`, plus best-effort directory fsync), best-effort wipe of transient
 * wrapped copies. Combined with Keystore keys being non-exportable and not backed up, there is
 * no clear backup of secrets.
 *
 * Name binding + migration: writes go through [AndroidKeystore.encrypt] with this storage `name`
 * bound into the current (v3) AEAD AAD, and reads authenticate `name` through
 * [AndroidKeystore.decrypt]. Legacy v1/v2 blobs remain readable (v2 also includes the historical
 * name-bearing layouts); after a successful legacy read the plaintext is re-wrapped as v3 under
 * the requested name and replaces the old file only if that file is still byte-identical to what
 * was decrypted. Migration failure keeps the old readable blob (and wipes the recovered
 * plaintext before reporting the failure).
 *
 * Thread/process safety: every public operation is `@Synchronized` on this instance, takes a
 * cross-process `FileChannel.lock` on [LOCK_FILE_NAME] in [storageDirectory], and then the
 * process-wide per-alias lock shared with [AndroidKeystore] (always file lock first, alias lock
 * second). Key use, generation, deletion, writes and removals for one alias/storage directory
 * cannot interleave across instances or cooperating processes. The cross-process lock is
 * advisory: every process touching these secrets must use this class (or an equivalent lock).
 *
 * Wrapping-key lifecycle: [remove] only deletes the stored blob. [removeAndDeleteKeyWhenEmpty]
 * additionally deletes the Android Keystore wrapping key once no stored blobs remain - but never
 * as a side effect of removing an absent name. If key deletion fails after the blob is gone,
 * retry with [deleteKeyWhenEmpty].
 *
 * "No clear backup" / `allowBackup`: this class does not and cannot disable `android:allowBackup`
 * itself (it is manifest-only) and intentionally does NOT edit shared `AndroidManifest.xml` / lib.
 * The shared `com.guardsync` manifest already has `android:allowBackup="false"` +
 * `android:fullBackupContent="false"` + `android:dataExtractionRules="@xml/data_extraction_rules"`
 * (excludes all domains from cloud-backup & device-transfer) + `android:usesCleartextTraffic="false"`.
 * [BackupPolicy.isApplicationBackupDisabled] honestly reports the live flag; storing under
 * `noBackupFilesDir` keeps secrets out of backup even if a host app leaves `allowBackup=true`.
 * A host app that creates this class MUST keep `android:allowBackup="false"`. We never write clear
 * backup and never add plaintext to any backupable location. Not editing shared manifest.
 *
 * No secrets logged: no `android.util.Log`, no `println`, no `System.err`; `name`s are not secret
 * but are still not emitted here; no secret bytes appear in exceptions.
 *
 * References existing GuardSync concepts: `GSK1` inner blob ([GSK1]), Rust `keystore::seal_secret`
 * produces it, [putGSK1]/[getGSK1] wrap/unwrap it, `com.guardsync` app id, `pairing_secret` naming,
 * no custom cipher / no "SGA-512", `#![forbid(unsafe_code)]`-style honesty, secrets never logged.
 *
 * `name` is a storage key only, NOT secret; it is never part of any secret. `name` validation
 * rejects path traversal; secrets never appear in filenames. Returned plaintext `ByteArray`s are
 * caller-owned; wipe with [GSK1.wipe]. JVM/Keystore cannot guarantee full erasure.
 */
class SecretStore @JvmOverloads constructor(
    context: Context,
    private val keystore: AndroidKeystore = AndroidKeystore(),
) {
    private val appContext: Context = context.applicationContext ?: context

    /** App-private, backup-excluded directory holding only ciphertext. */
    val storageDirectory: File =
        File(appContext.noBackupFilesDir, SUBDIRECTORY).apply {
            if (!isDirectory && !mkdirs() && !isDirectory) {
                throw KeystoreOperationException("could not create no-backup storage directory")
            }
        }

    /**
     * Wrap [secret] with Android Keystore and atomically persist ciphertext under [name]. [name]
     * is bound into the current (v3) AEAD AAD. Holds the alias and cross-process locks across
     * encryption AND the write, so key deletion cannot interleave.
     */
    @Synchronized
    fun put(name: String, secret: ByteArray) {
        // Validate for WRITE (247) before spending a keystore operation.
        val target = targetFile(name, forWrite = true)
        withStoreLocks { putLocked(target, name, secret) }
    }

    /** [GSK1.requireGSK1] then [put]. `name` must not contain the secret. */
    @Synchronized
    fun putGSK1(name: String, gsk1Blob: ByteArray) {
        GSK1.requireGSK1(gsk1Blob)
        val target = targetFile(name, forWrite = true)
        withStoreLocks { putLocked(target, name, gsk1Blob) }
    }

    /**
     * Read + unwrap. Returns null if absent. Legacy v1/v2 blobs are still readable and are
     * migrated to v3 under [name] after a successful read; v3 blobs must match [name]. Caller
     * must [GSK1.wipe] the result.
     */
    @Synchronized
    fun get(name: String): ByteArray? {
        val file = targetFile(name)
        return withStoreLocks { getLocked(file, name) }
    }

    /** [get] + verify recovered `GSK1`. Returns null if absent; wipes on verification failure. */
    @Synchronized
    fun getGSK1(name: String): ByteArray? {
        val file = targetFile(name)
        return withStoreLocks {
            val recovered = getLocked(file, name) ?: return@withStoreLocks null
            try {
                GSK1.requireGSK1(recovered)
                recovered
            } catch (t: Throwable) {
                GSK1.wipe(recovered)
                throw t
            }
        }
    }

    /**
     * Remove a stored ciphertext blob. Does NOT delete the wrapping key; use
     * [removeAndDeleteKeyWhenEmpty] when this may be the last stored secret.
     */
    @Synchronized
    fun remove(name: String): Boolean {
        val target = targetFile(name)
        return withStoreLocks { removeLocked(target) }
    }

    /**
     * Remove the blob under [name] and, only if a blob was actually removed and no stored blobs
     * remain, delete the Android Keystore wrapping key. Returns what [remove] returns (true also
     * when the blob was already absent).
     *
     * Removing an absent name NEVER deletes the key as a side effect. The emptiness check and
     * the key deletion happen under the alias AND cross-process locks, so an in-flight
     * encryption/write in another instance or cooperating process cannot be undercut. If key
     * deletion fails after the blob is gone, retry with [deleteKeyWhenEmpty].
     *
     * Only blobs in this store's [storageDirectory] are considered. The Android Keystore key is
     * identified by [AndroidKeystore.keyAlias] and may be shared by other stores/directories; do
     * not call this while another store still uses the same alias.
     */
    @Synchronized
    fun removeAndDeleteKeyWhenEmpty(name: String): Boolean {
        val target = targetFile(name)
        return withStoreLocks {
            val existed = target.exists()
            val removed = removeLocked(target)
            if (existed && removed) {
                deleteKeyWhenEmptyLocked()
            }
            removed
        }
    }

    /**
     * Delete the wrapping key iff no stored blobs remain. Returns true when the key is absent
     * afterwards (deleted now or already absent), false when blobs remain. Safe to retry after a
     * failed deletion from [removeAndDeleteKeyWhenEmpty].
     */
    @Synchronized
    fun deleteKeyWhenEmpty(): Boolean = withStoreLocks { deleteKeyWhenEmptyLocked() }

    /** Whether a ciphertext blob exists under [name]. */
    @Synchronized
    fun contains(name: String): Boolean {
        val target = targetFile(name)
        return withStoreLocks { target.isFile }
    }

    /** Stored names (keys), not secrets; `.gsw` suffix stripped. Temp files are ignored. */
    @Synchronized
    fun names(): List<String> = withStoreLocks { listStoredNames() }

    /**
     * Create a unique temp file for one atomic write, in [storageDirectory]. Unique per call so
     * concurrent writers (even on different [SecretStore] instances) never share a temp path.
     * Visible for tests.
     */
    internal fun newTempFile(): File =
        File.createTempFile(TEMP_FILE_PREFIX, TEMP_FILE_SUFFIX, storageDirectory)

    // ---- internals ----

    /**
     * Cross-process advisory lock on [LOCK_FILE_NAME]. The per-path monitor prevents
     * `OverlappingFileLockException` between threads of this JVM that use different alias locks.
     */
    private fun <T> withFileLock(block: () -> T): T {
        val lockFile = File(storageDirectory, LOCK_FILE_NAME)
        synchronized(fileLockMonitor(lockFile)) {
            val stream = try {
                FileOutputStream(lockFile, true)
            } catch (e: IOException) {
                throw KeystoreOperationException("could not open the cross-process lock", e)
            }
            try {
                val lock = try {
                    stream.channel.lock()
                } catch (e: IOException) {
                    throw KeystoreOperationException("could not acquire the cross-process lock", e)
                }
                try {
                    return block()
                } finally {
                    try {
                        lock.release()
                    } catch (e: IOException) {
                        // Closing the channel below also releases the lock; never mask block().
                    }
                }
            } finally {
                try {
                    stream.close()
                } catch (e: IOException) {
                    // The lock is released by the close attempt; nothing else to do.
                }
            }
        }
    }

    /** Serializes with [AndroidKeystore] on the same alias (reentrant on the same thread). */
    private fun <T> withKeyLock(block: () -> T): T =
        synchronized(AndroidKeystore.aliasLock(keystore.keyAlias), block)

    /** Lock order is always cross-process file lock, then alias lock. */
    private fun <T> withStoreLocks(block: () -> T): T = withFileLock { withKeyLock(block) }

    /**
     * [forWrite] keeps the 247 limit for new writes; reads/removals accept the historical
     * 248-251 range so older blobs are not stranded.
     */
    private fun targetFile(name: String, forWrite: Boolean = false): File {
        validateName(name, if (forWrite) MAX_NAME_LENGTH else MAX_READ_NAME_LENGTH)
        return File(storageDirectory, name + FILE_SUFFIX)
    }

    private fun removeLocked(file: File): Boolean = !file.exists() || file.delete()

    private fun readBlob(file: File): ByteArray =
        try {
            file.readBytes()
        } catch (e: IOException) {
            throw KeystoreOperationException("failed to read encrypted blob", e)
        }

    private fun putLocked(target: File, name: String, secret: ByteArray) {
        val wrapped = keystore.encrypt(secret, name)
        try {
            writeAtomic(target, wrapped)
        } finally {
            // Ciphertext, not plaintext; caller keeps ownership of `secret`.
            wrapped.fill(0)
        }
    }

    /** Caller holds the store locks. */
    private fun getLocked(file: File, name: String): ByteArray? {
        if (!file.isFile) return null
        val wrapped = readBlob(file)
        try {
            val recovered = keystore.decrypt(wrapped, name)
            val version = AndroidKeystore.wrappedVersion(wrapped)
            if (version != null && version != AndroidKeystore.WRAPPED_VERSION) {
                migrateToCurrentVersion(file, name, wrapped, recovered)
            }
            return recovered
        } finally {
            wrapped.fill(0)
        }
    }

    /**
     * Re-wrap a legacy v1/v2 blob as v3 bound to [name] and replace the file only if it is still
     * byte-identical to [original]. Caller holds the store locks. On failure the plaintext is
     * wiped and a [KeystoreOperationException] is thrown; the old file is left untouched.
     */
    private fun migrateToCurrentVersion(
        file: File,
        name: String,
        original: ByteArray,
        plaintext: ByteArray,
    ) {
        var migrated = false
        try {
            val rewrapped = keystore.encrypt(plaintext, name)
            try {
                val current = readBlob(file)
                try {
                    if (!current.contentEquals(original)) {
                        throw KeystoreOperationException("stored secret changed during migration")
                    }
                    writeAtomic(file, rewrapped)
                    migrated = true
                } finally {
                    current.fill(0)
                }
            } finally {
                rewrapped.fill(0)
            }
        } catch (t: Throwable) {
            if (t is VirtualMachineError) throw t
            throw if (t is KeystoreOperationException) t
            else KeystoreOperationException("failed to migrate stored secret", t)
        } finally {
            // Best effort, also when a VirtualMachineError is rethrown: never leave the
            // decrypted plaintext behind on a failed migration.
            if (!migrated) GSK1.wipe(plaintext)
        }
    }

    /** Caller holds the store locks. */
    private fun deleteKeyWhenEmptyLocked(): Boolean {
        if (listStoredNames().isNotEmpty()) return false
        keystore.deleteKey()
        return true
    }

    private fun listStoredNames(): List<String> = storedSecretNames(storageDirectory)

    private fun validateName(name: String, maxLength: Int) {
        require(name.isNotEmpty()) { "name must not be empty" }
        require(name.length <= maxLength) { "name too long" }
        require(NAME_REGEX.matches(name)) { "name has disallowed characters" }
        require(!name.contains("..")) { "name must not contain '..'" }
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val tmp = try {
            newTempFile()
        } catch (e: IOException) {
            throw KeystoreOperationException("failed to persist encrypted blob", e)
        }
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync() // data is durable before the rename
            }
            replaceAtomically(tmp, target)
            fsyncDirectory(storageDirectory)
        } catch (e: IOException) {
            throw KeystoreOperationException("failed to persist encrypted blob", e)
        } catch (e: ErrnoException) {
            throw KeystoreOperationException("failed to persist encrypted blob", e)
        } catch (e: SecurityException) {
            throw KeystoreOperationException("failed to persist encrypted blob", e)
        } finally {
            tmp.delete() // no-op after a successful rename; removes a half-written temp otherwise
        }
    }

    /**
     * Atomically replaces [target] with [tmp]: `rename(2)` semantics on Android, so a crash
     * leaves either the old or the new file, never neither. API 26+ uses NIO; API 24-25 uses
     * `android.system.Os.rename` (API 21+). Any NIO failure falls back to rename(2); there is no
     * delete-then-rename path.
     */
    private fun replaceAtomically(tmp: File, target: File) {
        // Keep Build.VERSION.SDK_INT >= O visible to lint at the API-26 call site.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            renameStrategyFor(Build.VERSION.SDK_INT) == RenameStrategy.NIO_ATOMIC_MOVE
        ) {
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
                return
            } catch (e: IOException) {
                // Includes FileAlreadyExistsException and AtomicMoveNotSupportedException:
                // ATOMIC_MOVE may legally ignore REPLACE_EXISTING on some providers.
            } catch (e: UnsupportedOperationException) {
                // Some providers do not implement ATOMIC_MOVE; rename(2) does.
            }
        }
        Os.rename(tmp.absolutePath, target.absolutePath)
    }

    /** Best-effort directory fsync so the rename itself survives a crash (API 26+ only). */
    private fun fsyncDirectory(directory: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { channel ->
                    channel.force(true)
                }
            } catch (e: IOException) {
                // Some platforms/filesystems refuse directory fsync; the rename is still atomic.
            } catch (e: UnsupportedOperationException) {
                // Best effort.
            } catch (e: SecurityException) {
                // Best effort.
            }
        }
    }

    companion object {
        /** Subdirectory under `noBackupFilesDir`. */
        const val SUBDIRECTORY: String = "guardsync-keystore"

        /** Ciphertext file suffix. */
        const val FILE_SUFFIX: String = ".gsw"

        /** Advisory cross-process lock file; never contains secrets. */
        internal const val LOCK_FILE_NAME: String = ".store.lock"

        /**
         * Prefix of the unique per-write temp file (`createTempFile` in [storageDirectory]).
         * Deliberately does not embed the storage name, so a max-length name cannot overflow
         * `NAME_MAX` and concurrent writes never share a path.
         */
        internal const val TEMP_FILE_PREFIX: String = ".gsw-"

        /** Suffix of temp files; [names] ignores anything with it. */
        internal const val TEMP_FILE_SUFFIX: String = ".tmp"

        /**
         * Max storage-key length for NEW writes. Android filesystems cap a filename component
         * at 255 bytes (`NAME_MAX`); a persisted blob is `name + ".gsw"` (4 extra bytes) and temp
         * files use a short fixed prefix instead of the name. 247 is a conservative cap that
         * preserves the historical limit and leaves ample headroom.
         */
        const val MAX_NAME_LENGTH: Int = 247

        /**
         * Max storage-key length accepted for reads/removals: the earliest build allowed names
         * up to 251 characters (255-byte `NAME_MAX` minus `.gsw`). New writes stay capped at
         * [MAX_NAME_LENGTH]; historical blobs are readable and migrate on read.
         */
        internal const val MAX_READ_NAME_LENGTH: Int = 251

        /** Storage-key allowlist; no separators, no `..`, no whitespace. */
        val NAME_REGEX: Regex = Regex("[A-Za-z0-9][A-Za-z0-9._-]*")

        /** Per-lock-file monitors; prevents overlapping in-JVM file locks. */
        private val fileLockMonitors: ConcurrentHashMap<String, Any> = ConcurrentHashMap()

        internal fun fileLockMonitor(lockFile: File): Any {
            val key = lockFile.absolutePath
            fileLockMonitors[key]?.let { return it }
            val fresh = Any()
            return fileLockMonitors.putIfAbsent(key, fresh) ?: fresh
        }
    }
}

/** How [SecretStore] replaces a persisted blob on the running API level. */
internal enum class RenameStrategy {
    /** `Files.move(ATOMIC_MOVE, REPLACE_EXISTING)` (API 26+). */
    NIO_ATOMIC_MOVE,

    /** `android.system.Os.rename` (API 21-25). */
    OS_RENAME,
}

internal fun renameStrategyFor(sdkInt: Int): RenameStrategy =
    if (sdkInt >= Build.VERSION_CODES.O) RenameStrategy.NIO_ATOMIC_MOVE else RenameStrategy.OS_RENAME

/**
 * Stored secret names in [directory]. A null listing (I/O error or not a directory) is an ERROR,
 * never "no secrets": treating it as empty would let key cleanup delete a still-needed key.
 */
internal fun storedSecretNames(directory: File): List<String> {
    val files = directory.listFiles()
        ?: throw KeystoreOperationException("could not list stored secrets")
    return files
        .filter {
            it.isFile &&
                it.name.endsWith(SecretStore.FILE_SUFFIX) &&
                !it.name.endsWith(SecretStore.TEMP_FILE_SUFFIX)
        }
        .map { it.name.removeSuffix(SecretStore.FILE_SUFFIX) }
        .sorted()
}

/**
 * Honest backup posture. Does NOT disable `allowBackup` (manifest-only) and does NOT edit shared
 * `AndroidManifest.xml`. A host app MUST set `android:allowBackup="false"`. Secrets here are only
 * ever ciphertext in `noBackupFilesDir`; Android Keystore keys are not backed up.
 */
object BackupPolicy {
    /** Required manifest value for `android:allowBackup`. */
    const val REQUIRED_ALLOW_BACKUP: Boolean = false

    /** Required `android:fullBackupContent` value (false) for API <= 30 hosts. */
    const val REQUIRED_FULL_BACKUP_CONTENT: Boolean = false

    /** Live flag: true iff `ApplicationInfo.FLAG_ALLOW_BACKUP` is NOT set on this app. */
    fun isApplicationBackupDisabled(context: Context): Boolean =
        (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) == 0

    /** Backup-excluded ciphertext directory used by [SecretStore]. */
    fun noBackupStorageDirectory(context: Context): File =
        File(
            (context.applicationContext ?: context).noBackupFilesDir,
            SecretStore.SUBDIRECTORY,
        )
}
