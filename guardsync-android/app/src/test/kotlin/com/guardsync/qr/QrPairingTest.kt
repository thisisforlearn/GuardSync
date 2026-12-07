package com.guardsync.qr

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Tests for the QR pairing layer: AEAD seal/open, envelope + payload validation, strict JSON,
 * pairing id / safety number symmetry, saturating time math, and key hygiene.
 *
 * Uses fixed keys and fixed timestamps only; no secret from a real device is involved.
 *
 * JSON policy as implemented: the parser is strict about syntax (trailing content, duplicate
 * keys, wrong types, missing known fields), but [QrPairingPayload.fromJson] ignores unknown
 * extra fields for forward compatibility. [strictJsonAcceptsUnknownExtraField] documents that.
 */
class QrPairingTest {

    private val keyA = ByteArray(32) { it.toByte() }
    private val keyB = ByteArray(32) { (255 - it).toByte() }
    private val otherKeyA = ByteArray(32) { (it * 3 + 7).toByte() }
    private val pairingKey = PairingKey.fromBytes(ByteArray(32) { (it * 7 + 1).toByte() })
    private val otherPairingKey = PairingKey.fromBytes(ByteArray(32) { (it * 11 + 3).toByte() })

    @Before
    fun resetReplayState() = QrPairing.clearReplayState()

    private fun payload(created: Long = CREATED, expiry: Long = 3600L): QrPairingPayload =
        QrPairing.newPayload(
            deviceId = "device-1",
            deviceName = "Test phone",
            identityPublic = keyA,
            ephemeralPublic = keyB,
            createdUnix = created,
            expirySecs = expiry,
        )

    // ---------- seal / open ----------

    @Test
    fun sealOpenRoundtripWithAad() {
        val p = payload()
        val pairingId = ByteArray(16) { it.toByte() }
        val qr = QrPairing.sealToQr(p, pairingKey, pairingId)
        assertTrue(qr.startsWith(QrPairing.QR_PREFIX))
        assertEquals(p, QrPairing.openSealed(qr, pairingKey, pairingId, nowUnix = CREATED + 1))
    }

    @Test
    fun sealOpenRoundtripWithoutAad() {
        val p = payload()
        val qr = QrPairing.sealToQr(p, pairingKey)
        assertEquals(p, QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1))
    }

    @Test
    fun wrongKeyFailsAuthentication() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealed(qr, otherPairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun wrongPairingIdFailsAuthentication() {
        val qr = QrPairing.sealToQr(payload(), pairingKey, ByteArray(16) { 1 })
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealed(qr, pairingKey, ByteArray(16) { 2 }, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun pairingIdBindingDistinguishesNullFromPresent() {
        val qr = QrPairing.sealToQr(payload(), pairingKey, ByteArray(16) { 1 })
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        }
    }

    // ---------- passphrase sealing (v2) ----------

    private val passphrase = "correct horse battery staple".toCharArray()

    @Test
    fun passphraseSealOpenRoundtrip() {
        val p = payload()
        val pid = ByteArray(16) { it.toByte() }
        val qr = QrPairing.sealToQrWithPassphrase(p, passphrase, pid)
        assertTrue(qr.startsWith(QrPairing.QR_PREFIX_V2))
        assertEquals(p, QrPairing.openSealedWithPassphrase(qr, passphrase, pid, nowUnix = CREATED + 1))
    }

    @Test
    fun wrongPassphraseFailsAuthentication() {
        val qr = QrPairing.sealToQrWithPassphrase(payload(), passphrase)
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealedWithPassphrase(qr, "wrong passphrase".toCharArray(), nowUnix = CREATED + 1)
        }
    }

    @Test
    fun tamperedV2SaltFailsAuthentication() {
        val qr = QrPairing.sealToQrWithPassphrase(payload(), passphrase)
        val body = Base64Url.decode(qr.removePrefix(QrPairing.QR_PREFIX_V2))
        body[0] = (body[0].toInt() xor 0x01).toByte()
        val tampered = QrPairing.QR_PREFIX_V2 + Base64Url.encode(body)
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealedWithPassphrase(tampered, passphrase, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun v2TruncatedAndOversizedBodiesRejected() {
        for (n in listOf(0, 1, QrPairing.SALT_LEN - 1, QrPairing.SALT_LEN, QrPairing.SALT_LEN + 1)) {
            val qr = QrPairing.QR_PREFIX_V2 + Base64Url.encode(ByteArray(n))
            assertThrows(QrPairingException.Malformed::class.java) {
                QrPairing.openSealedWithPassphrase(qr, passphrase, nowUnix = CREATED + 1)
            }
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealedWithPassphrase(
                QrPairing.QR_PREFIX_V2 + Base64Url.encode(ByteArray(QrPairing.MAX_SEALED_BYTES + 1)),
                passphrase, nowUnix = CREATED + 1,
            )
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealedWithPassphrase(
                QrPairing.QR_PREFIX_V2 + "A".repeat(QrPairing.MAX_SEALED_B64_LEN + 1),
                passphrase, nowUnix = CREATED + 1,
            )
        }
    }

    @Test
    fun passphraseLengthPolicy() {
        val qr = QrPairing.sealToQrWithPassphrase(payload(), passphrase)
        val tooShort = CharArray(QrPairing.MIN_PASSPHRASE_CHARS - 1) { 'a' }
        val tooLong = CharArray(QrPairing.MAX_PASSPHRASE_CHARS + 1) { 'a' }
        for (bad in listOf(CharArray(0), tooShort, tooLong)) {
            assertThrows(IllegalArgumentException::class.java) {
                QrPairing.sealToQrWithPassphrase(payload(), bad)
            }
            assertThrows(IllegalArgumentException::class.java) {
                QrPairing.openSealedWithPassphrase(qr, bad, nowUnix = CREATED + 1)
            }
        }
        // The documented minimum is accepted on both sides.
        val min = CharArray(QrPairing.MIN_PASSPHRASE_CHARS) { 'a' }
        val minQr = QrPairing.sealToQrWithPassphrase(payload(), min)
        QrPairing.openSealedWithPassphrase(minQr, min, nowUnix = CREATED + 1)
    }

    @Test
    fun v2EnvelopeVersionCheckedBeforeKeyDerivation() {
        val envelope = ByteArray(QrSealing.MIN_ENVELOPE_LEN)
        envelope[0] = 2
        val qr = QrPairing.QR_PREFIX_V2 + Base64Url.encode(ByteArray(QrPairing.SALT_LEN) + envelope)
        val e = assertThrows(QrPairingException.UnsupportedVersion::class.java) {
            QrPairing.openSealedWithPassphrase(qr, passphrase, nowUnix = CREATED + 1)
        }
        assertEquals(2, e.version)
    }

    @Test
    fun v2MaxAgeRejectsStalePayloadBeforeReplay() {
        val qr = QrPairing.sealToQrWithPassphrase(payload(), passphrase)
        QrPairing.openSealedWithPassphrase(qr, passphrase, nowUnix = CREATED + 100, maxAgeSecs = 100)
        assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealedWithPassphrase(qr, passphrase, nowUnix = CREATED + 101, maxAgeSecs = 100)
        }
    }

    @Test
    fun v1AndV2PrefixesAreNotInterchangeable() {
        val v1 = QrPairing.sealToQr(payload(), pairingKey)
        val v2 = QrPairing.sealToQrWithPassphrase(payload(), passphrase)
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealedWithPassphrase(v1, passphrase, nowUnix = CREATED + 1)
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(v2, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun pbkdf2KnownAnswers() {
        // Vectors independently computed with Python hashlib.pbkdf2_hmac('sha256', ...).
        assertEquals(
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            QrPairing.pbkdf2HmacSha256("password".toCharArray(), "salt".toByteArray(), 1, 32).toHex(),
        )
        assertEquals(
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            QrPairing.pbkdf2HmacSha256("password".toCharArray(), "salt".toByteArray(), 4096, 32).toHex(),
        )
        // UTF-8 passphrase (non-ASCII + emoji) exercises the encoder.
        assertEquals(
            "339eab60dcacd656b47c0438e67be0995b1857004689c42dbea50df1b2a75a9d",
            QrPairing.pbkdf2HmacSha256(
                "pässwörd\uD83D\uDD11".toCharArray(), ByteArray(16) { it.toByte() }, 1000, 32,
            ).toHex(),
        )
        // dkLen=64 spans two SHA-256 blocks.
        assertEquals(
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" +
                "830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d9",
            QrPairing.pbkdf2HmacSha256("password".toCharArray(), "salt".toByteArray(), 2, 64).toHex(),
        )
        // Malformed UTF-16 cannot be silently replaced by the passphrase encoder.
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.pbkdf2HmacSha256(String(charArrayOf(0xD800.toChar())).toCharArray(), ByteArray(16), 1, 32)
        }
    }

    @Test
    fun saltIsFreshPerSeal() {
        val p = payload()
        val a = Base64Url.decode(QrPairing.sealToQrWithPassphrase(p, passphrase).removePrefix(QrPairing.QR_PREFIX_V2))
        val b = Base64Url.decode(QrPairing.sealToQrWithPassphrase(p, passphrase).removePrefix(QrPairing.QR_PREFIX_V2))
        assertFalse(a.copyOfRange(0, QrPairing.SALT_LEN).contentEquals(b.copyOfRange(0, QrPairing.SALT_LEN)))
    }

    // ---------- replay ----------

    @Test
    fun samePayloadOpenedTwiceIsRejectedAsReplay() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        assertThrows(QrPairingException.Replay::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 2)
        }
    }

    @Test
    fun replayIsKeyedByPairingIdAndNonce() {
        val pidA = ByteArray(16) { 1 }
        val pidB = ByteArray(16) { 2 }
        val qrA = QrPairing.sealToQr(payload(), pairingKey, pidA)
        val qrB = QrPairing.sealToQr(payload(), pairingKey, pidB)
        QrPairing.openSealed(qrA, pairingKey, pidA, nowUnix = CREATED + 1)
        QrPairing.openSealed(qrB, pairingKey, pidB, nowUnix = CREATED + 1)
        assertThrows(QrPairingException.Replay::class.java) {
            QrPairing.openSealed(qrA, pairingKey, pidA, nowUnix = CREATED + 2)
        }
    }

    @Test
    fun clearReplayStateAllowsReopen() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        QrPairing.clearReplayState()
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
    }

    @Test
    fun discardReplayEntryRemovesOnlyThatEntry() {
        val pid = ByteArray(8) { 7 }
        val p1 = payload()
        val p2 = payload()
        val qr1 = QrPairing.sealToQr(p1, pairingKey, pid)
        val qr2 = QrPairing.sealToQr(p2, pairingKey, pid)
        QrPairing.openSealed(qr1, pairingKey, pid, nowUnix = CREATED + 1)
        QrPairing.openSealed(qr2, pairingKey, pid, nowUnix = CREATED + 1)

        assertTrue(QrPairing.discardReplayEntry(p1.nonceB64, pid))
        assertFalse(QrPairing.discardReplayEntry(p1.nonceB64, pid))
        QrPairing.openSealed(qr1, pairingKey, pid, nowUnix = CREATED + 2) // allowed again
        assertThrows(QrPairingException.Replay::class.java) {
            QrPairing.openSealed(qr2, pairingKey, pid, nowUnix = CREATED + 2) // still remembered
        }
    }

    @Test
    fun expiredPayloadIsExpiredNotReplay() {
        val p = payload(expiry = 60L)
        val qr = QrPairing.sealToQr(p, pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 59)
        assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 60)
        }
    }

    @Test
    fun replayCacheIsBoundedLruAndExpires() {
        val cache = QrReplayCache(maxEntries = 2)
        val pid = ByteArray(8) { 3 }
        assertTrue(cache.record(pid, "a", nowUnix = 100, expiresUnix = 200))
        assertTrue(cache.record(pid, "b", nowUnix = 100, expiresUnix = 200))
        assertFalse(cache.record(pid, "a", nowUnix = 100, expiresUnix = 200)) // replay, and marks "a" recent
        assertTrue(cache.record(pid, "c", nowUnix = 100, expiresUnix = 200)) // evicts LRU "b"
        assertEquals(2, cache.size())
        assertFalse(cache.record(pid, "c", nowUnix = 100, expiresUnix = 200)) // still held
        assertTrue(cache.record(pid, "b", nowUnix = 100, expiresUnix = 200)) // was evicted; evicts LRU "a"
        assertTrue(cache.record(pid, "a", nowUnix = 100, expiresUnix = 200)) // was evicted by "b"

        val shortLived = QrReplayCache(maxEntries = 4)
        assertTrue(shortLived.record(pid, "d", nowUnix = 100, expiresUnix = 150))
        assertFalse(shortLived.record(pid, "d", nowUnix = 149, expiresUnix = 150))
        assertTrue(shortLived.record(pid, "d", nowUnix = 150, expiresUnix = 300)) // expired at 150
    }

    @Test
    fun replayExpiryUsesEarlierOfPayloadExpiryAndRotationBound() {
        val longLived = payload(expiry = QrPairing.ROTATION_PERIOD_SECS * 2)
        assertEquals(
            CREATED + QrPairing.ROTATION_PERIOD_SECS,
            QrPairing.replayExpiryUnix(longLived),
        )
        val shortLived = payload(expiry = 60L)
        assertEquals(CREATED + 60L, QrPairing.replayExpiryUnix(shortLived))
    }

    @Test
    fun clockRollbackCannotReArmAReplay() {
        val cache = QrReplayCache(maxEntries = 8)
        val pid = ByteArray(8) { 5 }
        assertTrue(cache.record(pid, "n", nowUnix = 100, expiresUnix = 150))
        assertFalse(cache.record(pid, "n", nowUnix = 120, expiresUnix = 150))
        // Observing a later time purges the entry...
        assertTrue(cache.record(pid, "other", nowUnix = 200, expiresUnix = 300))
        // ...but a rolled-back clock must not revive it.
        assertFalse(cache.record(pid, "n", nowUnix = 120, expiresUnix = 150))
        assertFalse(cache.record(pid, "n", nowUnix = 149, expiresUnix = 150))
    }

    @Test
    fun replaySnapshotAndSeedSurviveRestart() {
        val cache = QrReplayCache(maxEntries = 8)
        val pid = ByteArray(8) { 6 }
        val nonce = Base64Url.encode(ByteArray(32) { 1 })
        val oldNonce = Base64Url.encode(ByteArray(32) { 2 })
        assertTrue(cache.record(pid, nonce, nowUnix = 200, expiresUnix = 300))
        val snapshot = cache.snapshot()
        assertEquals(1, snapshot.entries.size)
        assertEquals(200L, snapshot.highWaterUnix)

        val restored = QrReplayCache(maxEntries = 8)
        restored.seed(snapshot, nowUnix = 100) // clock rolled back across restart
        assertFalse(restored.record(pid, nonce, nowUnix = 100, expiresUnix = 300))
        // The high-water mark is restored too: anything expiring before it stays dead.
        assertFalse(restored.record(pid, oldNonce, nowUnix = 100, expiresUnix = 150))
    }

    @Test
    fun seedRejectsMalformedSnapshot() {
        val cache = QrReplayCache(maxEntries = 2)
        assertThrows(IllegalArgumentException::class.java) {
            cache.seed(QrReplaySnapshot(listOf(QrReplayEntry("", "not-base64!", 200)), 0), 100)
        }
        assertThrows(IllegalArgumentException::class.java) {
            cache.seed(QrReplaySnapshot(listOf(QrReplayEntry("", Base64Url.encode(ByteArray(31)), 200)), 0), 100)
        }
        assertEquals(0, cache.size())
    }

    @Test
    fun seedRejectsOutOfRangeHighWater() {
        val now = 1_000L
        val cache = QrReplayCache(maxEntries = 4)
        for (bad in listOf(-1L, now + QrPairing.MAX_FUTURE_SKEW_SECS + 1, Long.MAX_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) {
                cache.seed(QrReplaySnapshot(emptyList(), bad), now)
            }
        }
        // Boundary is accepted (not clamped).
        cache.seed(QrReplaySnapshot(emptyList(), now + QrPairing.MAX_FUTURE_SKEW_SECS), now)
        assertEquals(now + QrPairing.MAX_FUTURE_SKEW_SECS, cache.snapshot().highWaterUnix)

        // A fresh cache's own (empty) snapshot is always seedable.
        val fresh = QrReplayCache(maxEntries = 4).snapshot()
        assertEquals(0L, fresh.highWaterUnix)
        QrReplayCache(maxEntries = 4).seed(fresh, nowUnix = 1_700_000_000L)
    }

    @Test
    fun qrReplayStateCanBePersistedAcrossRestart() {
        val p = payload()
        val qr = QrPairing.sealToQr(p, pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        val snapshot = QrPairing.snapshotReplayState()
        QrPairing.clearReplayState()
        QrPairing.seedReplayState(snapshot, nowUnix = CREATED + 1)
        assertThrows(QrPairingException.Replay::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 2)
        }
    }

    @Test
    fun replayCacheAdmitsExactlyOneConcurrentRecord() {
        val cache = QrReplayCache(maxEntries = 64)
        val pid = ByteArray(8) { 4 }
        val threads = 8
        val start = java.util.concurrent.CountDownLatch(1)
        val accepted = java.util.concurrent.atomic.AtomicInteger()
        val pool = java.util.concurrent.Executors.newFixedThreadPool(threads)
        try {
            val futures = (1..threads).map {
                pool.submit {
                    start.await()
                    if (cache.record(pid, "same-nonce", nowUnix = 100, expiresUnix = 200)) accepted.incrementAndGet()
                }
            }
            start.countDown()
            futures.forEach { it.get() }
        } finally {
            pool.shutdownNow()
        }
        assertEquals(1, accepted.get())
    }

    // ---------- AAD version binding ----------

    @Test
    fun envelopeVersionIsBoundExactlyOnceInAad() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        val b64 = qr.removePrefix(QrPairing.QR_PREFIX)
        // QrPairing binds only pairingId; QrSealing prepends exactly one version byte.
        QrSealing.open(pairingKey, b64, ByteArray(0), QrPairing.MAX_PAYLOAD_BYTES)
        assertThrows(QrPairingException.Auth::class.java) {
            QrSealing.open(
                pairingKey, b64,
                byteArrayOf(QrPairing.ENVELOPE_VERSION.toByte()),
                QrPairing.MAX_PAYLOAD_BYTES,
            )
        }
    }

    @Test
    fun qrSealingRoundtripsWithVersionedAad() {
        val plaintext = "hello".toByteArray()
        val sealed = QrSealing.seal(pairingKey, plaintext, byteArrayOf(9, 8, 7))
        assertArrayEquals(plaintext, QrSealing.open(pairingKey, sealed, byteArrayOf(9, 8, 7), 64))
        assertThrows(QrPairingException.Auth::class.java) {
            QrSealing.open(pairingKey, sealed, byteArrayOf(9, 8), 64)
        }
    }

    // ---------- strict UTF-8 ----------

    @Test
    fun invalidUtf8InPlaintextIsRejectedNotReplaced() {
        val invalidSequences = listOf(
            byteArrayOf(0x80.toByte()), // lone continuation
            byteArrayOf(0xC3.toByte()), // truncated 2-byte sequence
            byteArrayOf(0xC0.toByte(), 0xAF.toByte()), // overlong '/'
            byteArrayOf(0xED.toByte(), 0xA0.toByte(), 0x80.toByte()), // UTF-8-encoded surrogate
            byteArrayOf(0xFF.toByte()),
        )
        for (bad in invalidSequences) {
            val sealed = QrSealing.seal(pairingKey, bad, ByteArray(0))
            assertThrows(QrPairingException.Malformed::class.java) {
                QrPairing.openSealed(QrPairing.QR_PREFIX + sealed, pairingKey, nowUnix = CREATED + 1)
            }
        }
    }

    @Test
    fun tamperedEnvelopeFailsAuthentication() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        val env = Base64Url.decode(qr.removePrefix(QrPairing.QR_PREFIX))
        env[env.size - 1] = (env[env.size - 1].toInt() xor 0x01).toByte()
        val tampered = QrPairing.QR_PREFIX + Base64Url.encode(env)
        assertThrows(QrPairingException.Auth::class.java) {
            QrPairing.openSealed(tampered, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun expiredAtExactBoundaryButValidJustBefore() {
        val p = payload(expiry = 60L)
        val qr = QrPairing.sealToQr(p, pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 59)
        assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 60)
        }
    }

    @Test
    fun maxAgeRejectsStalePayloadBeforeReplay() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 100, maxAgeSecs = 100)
        // Would be Replay if the age check ran after the replay record; it must be Expired.
        assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 101, maxAgeSecs = 100)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1, maxAgeSecs = -1)
        }
    }

    @Test
    fun createdInFutureAllowedOnlyWithinClockSkew() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        // Exactly at the skew bound is accepted.
        QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED - QrPairing.MAX_FUTURE_SKEW_SECS)
        // One second beyond is rejected with a distinct clock-skew message.
        val e = assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED - QrPairing.MAX_FUTURE_SKEW_SECS - 1)
        }
        assertTrue(e.message!!.contains("clock skew"))
    }

    @Test
    fun rotationPeriodRejected() {
        val p = payload(expiry = QrPairing.ROTATION_PERIOD_SECS * 2)
        val qr = QrPairing.sealToQr(p, pairingKey)
        assertThrows(QrPairingException.Expired::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + QrPairing.ROTATION_PERIOD_SECS)
        }
    }

    @Test
    fun oversizedBase64Rejected() {
        val qr = QrPairing.QR_PREFIX + "A".repeat(QrPairing.MAX_SEALED_B64_LEN + 1)
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun oversizedEnvelopeRejected() {
        val env = ByteArray(QrPairing.MAX_SEALED_BYTES + 1)
        env[0] = QrPairing.ENVELOPE_VERSION.toByte()
        val qr = QrPairing.QR_PREFIX + Base64Url.encode(env)
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun largeSurroundingWhitespaceIsScannedWithoutChangingResult() {
        val p = payload()
        val qr = QrPairing.sealToQr(p, pairingKey)
        val pad = " \t\r\n".repeat(250_000) // ~1 MiB each side
        assertEquals(p, QrPairing.openSealed(pad + qr + pad, pairingKey, nowUnix = CREATED + 1))
    }

    @Test
    fun oversizedBodyAfterWhitespaceIsRejected() {
        val pad = " ".repeat(1_000_000)
        val oversized = QrPairing.QR_PREFIX + "A".repeat(QrPairing.MAX_SEALED_B64_LEN + 1)
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(pad + oversized + pad, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun shortEnvelopeRejected() {
        val qr = QrPairing.QR_PREFIX + Base64Url.encode(ByteArray(10))
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun badBase64Rejected() {
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(QrPairing.QR_PREFIX + "!!!", pairingKey, nowUnix = CREATED + 1)
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(QrPairing.QR_PREFIX + "Zh", pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun missingPrefixOrEmptyBodyRejected() {
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed("not-a-guardsync-qr", pairingKey)
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.openSealed(QrPairing.QR_PREFIX, pairingKey)
        }
    }

    @Test
    fun payloadVersionMismatchRejected() {
        val qr = QrPairing.sealToQr(payload().copy(version = 2), pairingKey)
        assertThrows(QrPairingException.UnsupportedVersion::class.java) {
            QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun envelopeVersionMismatchRejected() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        val env = Base64Url.decode(qr.removePrefix(QrPairing.QR_PREFIX))
        env[0] = 2
        val mutated = QrPairing.QR_PREFIX + Base64Url.encode(env)
        assertThrows(QrPairingException.UnsupportedVersion::class.java) {
            QrPairing.openSealed(mutated, pairingKey, nowUnix = CREATED + 1)
        }
    }

    // ---------- strict JSON ----------

    @Test
    fun canonicalJsonRoundtrips() {
        val p = payload()
        assertEquals(p, QrPairingPayload.fromJson(p.toCanonicalJson()))
    }

    @Test
    fun emojiDeviceStringsRoundtripThroughJsonAndSeal() {
        val p = QrPairing.newPayload("device-\uD83D\uDE00", "Phone \uD83D\uDE00\uD83D\uDE80", keyA, keyB, CREATED, 3600L)
        assertEquals(p, QrPairingPayload.fromJson(p.toCanonicalJson()))
        val qr = QrPairing.sealToQr(p, pairingKey)
        assertEquals(p, QrPairing.openSealed(qr, pairingKey, nowUnix = CREATED + 1))
    }

    @Test
    fun loneSurrogatesRejectedByConstructionValidationWriterAndParser() {
        val loneHigh = String(charArrayOf('d', 0xD800.toChar()))
        val loneLow = String(charArrayOf('d', 0xDC00.toChar()))
        assertThrows(IllegalArgumentException::class.java) {
            QrPairing.newPayload("d", loneHigh, keyA, keyB, CREATED, 60)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrPairing.newPayload(loneLow, "n", keyA, keyB, CREATED, 60)
        }
        val now = CREATED + 1
        assertThrows(QrPairingException.Malformed::class.java) {
            payload().copy(deviceName = loneHigh).validate(now)
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            payload().copy(deviceId = loneLow).validate(now)
        }
        assertThrows(JsonException::class.java) {
            payload().copy(deviceName = loneHigh).toCanonicalJson()
        }
        // Escaped lone surrogate is rejected on the parse side too.
        val escaped = payload().toCanonicalJson().replaceFirst("\"Test phone\"", "\"\\uD800\"")
        assertThrows(QrPairingException.Malformed::class.java) { QrPairingPayload.fromJson(escaped) }
    }

    @Test
    fun strictJsonRejectsTrailingContent() {
        val json = payload().toCanonicalJson()
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson(json + "x")
        }
    }

    @Test
    fun strictJsonRejectsMissingField() {
        val json = payload().toCanonicalJson()
        val missingCounter = json.substringBefore(",\"counter\"") + "}"
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson(missingCounter)
        }
    }

    @Test
    fun strictJsonRejectsWrongType() {
        val json = payload().toCanonicalJson().replaceFirst("\"version\":1", "\"version\":\"1\"")
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson(json)
        }
    }

    @Test
    fun strictJsonRejectsDuplicateKey() {
        val json = payload().toCanonicalJson().replaceFirst("{", "{\"version\":1,")
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson(json)
        }
    }

    @Test
    fun strictJsonAcceptsUnknownExtraField() {
        // Documented behavior: unknown fields are ignored (forward compatibility). The
        // known schema is still validated - see the missing/duplicate/wrong-type tests.
        val p = payload()
        val withExtra = p.toCanonicalJson()
            .replaceFirst("{", "{\"futureField\":{\"nested\":[1,2,3]},")
        assertEquals(p, QrPairingPayload.fromJson(withExtra))
    }

    @Test
    fun strictJsonRejectsNonObjectAndOutOfRangeNumbers() {
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson("[1,2,3]")
        }
        val json = payload().copy(counter = Long.MAX_VALUE).toCanonicalJson()
            .replace("9223372036854775807", "9223372036854775808")
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairingPayload.fromJson(json)
        }
    }

    // ---------- payload validation ----------

    @Test
    fun validateRejectsMalformedFields() {
        val now = CREATED + 1
        val p = payload()
        assertThrows(QrPairingException.UnsupportedVersion::class.java) { p.copy(version = 2).validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(deviceId = "").validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) {
            p.copy(deviceName = "x".repeat(QrPairing.MAX_DEVICE_NAME_LEN + 1)).validate(now)
        }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(identityPublicB64 = "AAAA").validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(ephemeralPublicB64 = "AAAA").validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(nonceB64 = "!").validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(nonceB64 = "AAAA").validate(now) }
        assertThrows(QrPairingException.Malformed::class.java) { p.copy(counter = -1).validate(now) }
    }

    @Test
    fun newPayloadRejectsBadInputs() {
        fun build(
            deviceId: String = "d",
            deviceName: String = "n",
            identityPublic: ByteArray = keyA,
            ephemeralPublic: ByteArray = keyB,
            expirySecs: Long = 60,
            counter: Long = 0,
        ) = QrPairing.newPayload(deviceId, deviceName, identityPublic, ephemeralPublic, CREATED, expirySecs, counter)

        assertThrows(IllegalArgumentException::class.java) { build(deviceId = "") }
        assertThrows(IllegalArgumentException::class.java) {
            build(deviceId = "x".repeat(QrPairing.MAX_DEVICE_ID_LEN + 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            build(deviceName = "x".repeat(QrPairing.MAX_DEVICE_NAME_LEN + 1))
        }
        assertThrows(IllegalArgumentException::class.java) { build(identityPublic = ByteArray(31)) }
        assertThrows(IllegalArgumentException::class.java) { build(ephemeralPublic = ByteArray(33)) }
        assertThrows(IllegalArgumentException::class.java) { build(expirySecs = -1) }
        // Same rule validate() enforces: negative counters are rejected at construction.
        assertThrows(IllegalArgumentException::class.java) { build(counter = -1) }
        assertEquals(0L, build(counter = 0).counter)
    }

    // ---------- pairing id / safety number ----------

    @Test
    fun pairingIdIsSymmetricStableAndDomainSeparated() {
        val id = QrPairing.pairingId(keyA, keyB)
        assertEquals(32, id.size)
        assertEquals(
            "56d134eb43c3f7d64e744c653236a88663a134b9870287e6a1f7ba087edd11f3",
            id.toHex(),
        )
        assertArrayEquals(id, QrPairing.pairingId(keyB, keyA))
        assertEquals(
            "81c7c56b5e33d38b8831b33c303c2d7be79654a458fe60f6a87f638f9c5bf09d",
            QrPairing.pairingId(ByteArray(32), ByteArray(32) { 0xFF.toByte() }).toHex(),
        )
    }

    @Test
    fun pairingIdSnapshotIsDefensiveAndReplayConsistent() {
        val pid = ByteArray(16) { 1 }
        val snapshot = QrPairing.snapshotPairingId(pid)!!
        pid.fill(9)
        assertArrayEquals(ByteArray(16) { 1 }, snapshot)
        assertEquals(null, QrPairing.snapshotPairingId(null))

        // End-to-end: the replay key must match the AAD snapshot, not a later mutation.
        val qrPid = ByteArray(16) { 3 }
        val original = qrPid.copyOf()
        val qr = QrPairing.sealToQr(payload(), pairingKey, original)
        QrPairing.openSealed(qr, pairingKey, qrPid, nowUnix = CREATED + 1)
        qrPid.fill(4)
        assertThrows(QrPairingException.Replay::class.java) {
            QrPairing.openSealed(qr, pairingKey, original, nowUnix = CREATED + 2)
        }
    }

    @Test
    fun pairingIdRejectsWrongKeyLength() {
        // Both operands are checked: a valid first key must not mask a bad second key.
        assertThrows(IllegalArgumentException::class.java) { QrPairing.pairingId(ByteArray(31), keyB) }
        assertThrows(IllegalArgumentException::class.java) { QrPairing.pairingId(keyA, ByteArray(31)) }
        assertThrows(IllegalArgumentException::class.java) { QrPairing.pairingId(ByteArray(33), keyB) }
        assertThrows(IllegalArgumentException::class.java) { QrPairing.pairingId(keyA, ByteArray(33)) }
    }

    @Test
    fun safetyNumberIsSymmetricWithKnownVector() {
        val expected = "00259 06107 09104 98392 73818 83023 30055 85178 05414 05941 88814 44148"
        assertEquals(expected, QrPairing.safetyNumber(keyA, keyB))
        assertEquals(expected, QrPairing.safetyNumber(keyB, keyA))
        val pA = payload()
        val pB = pA.copy(identityPublicB64 = Base64Url.encode(keyB))
        assertEquals(expected, QrPairing.safetyNumber(pA, pB))
        assertEquals(expected, QrPairing.safetyNumber(pB, pA))
    }

    // ---------- saturating time math ----------

    @Test
    fun saturatingAddSaturates() {
        assertEquals(Long.MAX_VALUE, QrPairing.saturatingAdd(Long.MAX_VALUE, 1))
        assertEquals(Long.MAX_VALUE, QrPairing.saturatingAdd(Long.MAX_VALUE, Long.MAX_VALUE))
        assertEquals(Long.MIN_VALUE, QrPairing.saturatingAdd(Long.MIN_VALUE, -1))
        assertEquals(Long.MIN_VALUE, QrPairing.saturatingAdd(Long.MIN_VALUE, Long.MIN_VALUE))
        assertEquals(Long.MAX_VALUE - 1, QrPairing.saturatingAdd(Long.MAX_VALUE, -1))
        assertEquals(3L, QrPairing.saturatingAdd(1, 2))
        assertEquals(-2L, QrPairing.saturatingAdd(-5, 3))
    }

    // ---------- key hygiene ----------

    @Test
    fun pairingKeyRedactsCopiesAndWipes() {
        val source = ByteArray(32) { 1 }
        val key = PairingKey.fromBytes(source)
        assertEquals("PairingKey(REDACTED)", key.toString())
        assertFalse(key.isDestroyed)
        source[0] = 99 // caller mutation must not affect the key (defensive copy)
        assertEquals(1.toByte(), key.keyBytesCopy()[0])
        key.wipe()
        assertTrue(key.isDestroyed)
        assertThrows(IllegalStateException::class.java) { key.keyBytesCopy() }
        key.wipe() // idempotent
        assertThrows(IllegalStateException::class.java) { key.keyBytesCopy() }
    }

    @Test
    fun wipeDoesNotRevokeAnAlreadyTakenCopy() {
        // Documented in-flight window: an operation that copied the key before wipe() finishes
        // with that copy; wipe() only prevents *new* uses.
        val key = PairingKey.fromBytes(ByteArray(32) { 7 })
        val inFlight = key.keyBytesCopy()
        key.wipe()
        assertEquals(7.toByte(), inFlight[0])
        assertThrows(IllegalStateException::class.java) { key.keyBytesCopy() }
    }

    @Test
    fun wipedKeyCannotSealOrOpen() {
        val qr = QrPairing.sealToQr(payload(), pairingKey)
        val key = PairingKey.fromBytes(ByteArray(32) { 5 })
        key.wipe()
        assertThrows(IllegalStateException::class.java) {
            QrPairing.sealToQr(payload(), key)
        }
        assertThrows(IllegalStateException::class.java) {
            QrPairing.openSealed(qr, key, nowUnix = CREATED + 1)
        }
    }

    @Test
    fun pairingKeyRejectsWrongLengthAndGenerates32Bytes() {
        assertThrows(IllegalArgumentException::class.java) { PairingKey.fromBytes(ByteArray(31)) }
        assertEquals(32, PairingKey.generate().keyBytesCopy().size)
    }

    // ---------- size caps ----------

    @Test
    fun envelopeAndPlaintextCapsAreDistinct() {
        assertTrue(QrPairing.MAX_PAYLOAD_BYTES < QrPairing.MAX_SEALED_BYTES)
        val sealed = QrSealing.seal(pairingKey, ByteArray(11), ByteArray(0))
        // Envelope fits, but the caller's plaintext bound is exceeded.
        assertThrows(QrPairingException.Malformed::class.java) {
            QrSealing.open(pairingKey, sealed, ByteArray(0), maxBytes = 10)
        }
    }

    @Test
    fun b64dCapsEncodedAndDecodedLength() {
        assertEquals(0, QrPairing.b64d("").size)
        // 43691 chars is the largest canonical input decoding to exactly MAX_SEALED_BYTES.
        assertEquals(QrPairing.MAX_SEALED_BYTES, QrPairing.b64d("A".repeat(43691)).size)
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.b64d("A".repeat(43692)) // 32769 decoded bytes
        }
        // 64 KiB encoded is under the encoded cap but decodes to 48 KiB: decoded cap applies.
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.b64d("A".repeat(QrPairing.MAX_SEALED_B64_LEN))
        }
        assertThrows(QrPairingException.Malformed::class.java) {
            QrPairing.b64d("A".repeat(QrPairing.MAX_SEALED_B64_LEN + 1))
        }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private companion object {
        const val CREATED = 1_700_000_000L
    }
}
