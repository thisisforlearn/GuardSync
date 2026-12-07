// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.guardsync.qr.QrPairing
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Non-secret identities used in the pairing payload.
 *
 * The stable device id is derived from `Settings.Secure.ANDROID_ID` (falling back to
 * [Build.FINGERPRINT]) and hashed with SHA-256. It is an identifier for display/routing only:
 * it is not a secret and not a key. The 32-byte identity/ephemeral values are fresh random
 * identifiers, not signed keys; nothing in this app signs with them.
 */
object DeviceIdentity {

    /** Prefix making the hashed id recognizable inside the pairing payload. */
    private const val ID_PREFIX = "gs-"

    /** Domain separator for [ownIdentityPublic]; fixed length, no ambiguity. */
    private val OWN_IDENTITY_DOMAIN = "guardsync-own-identity".toByteArray(Charsets.UTF_8)

    /** Bytes of the SHA-256 digest kept for the id (80 bits). */
    private const val ID_BYTES = 10

    private const val HEX = "0123456789abcdef"

    /**
     * Stable, non-secret device id derived from [Settings.Secure.ANDROID_ID] or a build
     * fallback. The source value is hashed so the raw platform id is not carried in the QR.
     */
    fun stableDeviceId(context: Context): String {
        val androidId = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ANDROID_ID,
        )
        val source = if (!androidId.isNullOrBlank()) {
            androidId
        } else {
            Build.FINGERPRINT + "|" + Build.MODEL
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(source.toByteArray(Charsets.UTF_8))
        val id = StringBuilder(ID_PREFIX.length + ID_BYTES * 2)
        id.append(ID_PREFIX)
        for (i in 0 until ID_BYTES) {
            val value = digest[i].toInt() and 0xFF
            id.append(HEX[value ushr 4]).append(HEX[value and 0x0F])
        }
        digest.fill(0)
        return id.toString()
    }

    /** Human-readable device name from [Build.MODEL], or `null` when the build has none. */
    fun deviceName(): String? = Build.MODEL?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * This device's public identity value (32 bytes), derived deterministically from
     * [stableDeviceId]. It is a public identifier, **not** a key: nothing signs or decrypts
     * with it. It exists so the scanning side can combine the peer identity from a QR with a
     * stable local identity when displaying a peer fingerprint.
     */
    fun ownIdentityPublic(context: Context): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(OWN_IDENTITY_DOMAIN)
        digest.update(stableDeviceId(context).toByteArray(Charsets.UTF_8))
        return digest.digest()
    }

    /**
     * [QrPairing.PUBKEY_LEN] random bytes used as a public identity/ephemeral identifier.
     *
     * Honest scope: these are opaque public identifiers, not Ed25519 keys, and they are not
     * signed. They only give the payload stable, non-secret labels to compare.
     */
    fun randomPublicIdentifier(random: SecureRandom): ByteArray =
        ByteArray(QrPairing.PUBKEY_LEN).also { random.nextBytes(it) }
}
