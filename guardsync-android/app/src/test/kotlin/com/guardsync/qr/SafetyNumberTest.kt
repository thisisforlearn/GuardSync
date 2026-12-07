package com.guardsync.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Safety-number determinism, symmetry, formatting, and unsigned comparison. */
class SafetyNumberTest {

    private val a = ByteArray(32) { it.toByte() }
    private val b = ByteArray(32) { (255 - it).toByte() }
    private val zero = ByteArray(32)
    private val max = ByteArray(32) { 0xFF.toByte() }

    @Test
    fun matchesIndependentKnownVectors() {
        // Cross-checked against an independent implementation of the documented Rust algorithm.
        assertEquals(
            "00259 06107 09104 98392 73818 83023 30055 85178 05414 05941 88814 44148",
            SafetyNumber.safetyNumber(a, b),
        )
        assertEquals(
            "34719 16204 44525 21570 08415 66881 48885 80421 58806 37591 81937 43122",
            SafetyNumber.safetyNumber(zero, max),
        )
    }

    @Test
    fun isSymmetricAndDeterministic() {
        assertEquals(SafetyNumber.safetyNumber(a, b), SafetyNumber.safetyNumber(b, a))
    }

    @Test
    fun hasCanonicalGrouping() {
        val s = SafetyNumber.safetyNumber(a, b)
        assertEquals(SafetyNumber.SAFETY_DIGITS + SafetyNumber.SAFETY_DIGITS / SafetyNumber.GROUP - 1, s.length)
        val groups = s.split(' ')
        assertEquals(SafetyNumber.SAFETY_DIGITS / SafetyNumber.GROUP, groups.size)
        assertTrue(groups.all { it.length == SafetyNumber.GROUP && it.all(Char::isDigit) })
    }

    @Test
    fun rejectsWrongKeyLengths() {
        assertThrows(IllegalArgumentException::class.java) { SafetyNumber.safetyNumber(ByteArray(31), b) }
        assertThrows(IllegalArgumentException::class.java) { SafetyNumber.safetyNumber(a, ByteArray(33)) }
        assertThrows(IllegalArgumentException::class.java) { SafetyNumber.safetyNumber(ByteArray(0), b) }
    }

    @Test
    fun comparesUnsignedLexicographically() {
        assertEquals(0, SafetyNumber.compareUnsigned(byteArrayOf(1, 2), byteArrayOf(1, 2)))
        assertTrue(SafetyNumber.compareUnsigned(byteArrayOf(0x7F), byteArrayOf(0x80.toByte())) < 0)
        assertTrue(SafetyNumber.compareUnsigned(byteArrayOf(0x80.toByte()), byteArrayOf(0x7F)) > 0)
        assertTrue(SafetyNumber.compareUnsigned(byteArrayOf(1), byteArrayOf(1, 0)) < 0)
        assertTrue(SafetyNumber.compareUnsigned(byteArrayOf(1, 0), byteArrayOf(1)) > 0)
        assertTrue(SafetyNumber.compareUnsigned(byteArrayOf(0xFF.toByte()), byteArrayOf(0x00)) > 0)
    }
}
