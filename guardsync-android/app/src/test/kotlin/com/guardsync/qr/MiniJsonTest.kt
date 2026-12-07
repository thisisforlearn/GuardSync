package com.guardsync.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Strictness of the minimal JSON parser and determinism of its writer. */
class MiniJsonTest {

    @Test
    fun parsesObjectWithAllValueTypes() {
        val o = MiniJson.parse("""{"a":1,"b":[true,false,null],"c":"x","d":-2.5e3}""") as Json.JObj
        assertEquals(1L, o["a"]!!.asLong())
        val arr = o["b"] as Json.JArr
        assertEquals(3, arr.items.size)
        assertEquals(true, (arr.items[0] as Json.JBool).value)
        assertEquals(false, (arr.items[1] as Json.JBool).value)
        assertEquals(Json.JNull, arr.items[2])
        assertEquals("x", o["c"]!!.asString())
        assertEquals("-2.5e3", (o["d"] as Json.JNum).raw)
    }

    @Test
    fun parsesEmptyContainersAndWhitespace() {
        assertEquals(0, (MiniJson.parse(" {} ") as Json.JObj).entries.size)
        assertEquals(0, (MiniJson.parse("\t[]\n") as Json.JArr).items.size)
        assertEquals(42L, MiniJson.parse(" 42 ").asLong())
    }

    @Test
    fun parsesEscapes() {
        val s = MiniJson.parse("\"a\\\"b\\\\c\\n\\t\\u0041\"").asString()
        assertEquals("a\"b\\c\n\tA", s)
    }

    @Test
    fun unicodeEscapeRequiresExactlyFourAsciiHexDigits() {
        for (bad in listOf("\"\\u00G1\"", "\"\\u12\"", "\"\\u１２３４\"", "\"\\u٠٠٤١\"")) {
            assertThrows(JsonException::class.java) { MiniJson.parse(bad) }
        }
        assertEquals("A", MiniJson.parse("\"\\u0041\"").asString())
        assertEquals("é", MiniJson.parse("\"\\u00e9\"").asString())
    }

    @Test
    fun rejectsLoneSurrogatesButAcceptsPairs() {
        for (bad in listOf("\"\\uD800\"", "\"\\uDC00\"", "\"\\uD800x\"", "\"x\\uDC00\"")) {
            assertThrows(JsonException::class.java) { MiniJson.parse(bad) }
        }
        val high = String(charArrayOf(0xD800.toChar()))
        val low = String(charArrayOf(0xDC00.toChar()))
        assertThrows(JsonException::class.java) { MiniJson.parse("\"$high\"") }
        assertThrows(JsonException::class.java) { MiniJson.parse("\"$low\"") }
        assertEquals("\uD834\uDD1E", MiniJson.parse("\"\\uD834\\uDD1E\"").asString())
        assertEquals("\uD834\uDD1E", MiniJson.parse("\"\uD834\uDD1E\"").asString())
    }

    @Test
    fun writerAndParserAgreeOnSurrogates() {
        val emoji = "a\uD83D\uDE00b\uD834\uDD1Ec" // valid high+low pairs
        assertEquals(emoji, MiniJson.parse(MiniJson.quoted(emoji)).asString())
        assertEquals(emoji, MiniJson.parse("\"" + MiniJson.escape(emoji) + "\"").asString())

        val loneHigh = String(charArrayOf('x', 0xD800.toChar(), 'y'))
        val loneLow = String(charArrayOf('x', 0xDC00.toChar(), 'y'))
        assertThrows(JsonException::class.java) { MiniJson.quoted(loneHigh) }
        assertThrows(JsonException::class.java) { MiniJson.quoted(loneLow) }
        assertThrows(JsonException::class.java) { MiniJson.escape(loneHigh) }
        assertThrows(JsonException::class.java) { MiniJson.escape(loneLow) }
    }

    @Test
    fun asLongValidatesJsonNumberGrammar() {
        for (bad in listOf("+1", "01", "1.", ".5", "1e", "--1", "1 2", "", "١٢٣", "１２３", "0x10")) {
            assertThrows(JsonException::class.java) { Json.JNum(bad).asLong() }
        }
        assertEquals(42L, Json.JNum("42").asLong())
        assertEquals(-7L, Json.JNum("-7").asLong())
        assertEquals(0L, Json.JNum("0").asLong())
        // Valid JSON numbers that are not integers still fail the Long conversion.
        assertThrows(JsonException::class.java) { Json.JNum("1.0").asLong() }
        assertThrows(JsonException::class.java) { Json.JNum("1e3").asLong() }
    }

    @Test
    fun numbersMustUseAsciiDigits() {
        for (bad in listOf("١٢٣", "１２３", "-١", "1.٥", "1e٥")) {
            assertThrows(JsonException::class.java) { MiniJson.parse(bad) }
        }
        assertEquals(123L, MiniJson.parse("123").asLong())
        assertEquals(-45L, MiniJson.parse("-45").asLong())
    }

    @Test
    fun writerEscapesControlCharactersAndRoundtrips() {
        val original = "quote\" backslash\\ newline\n tab\t nul\u0000 é"
        val encoded = MiniJson.quoted(original)
        assertEquals("\"quote\\\" backslash\\\\ newline\\n tab\\t nul\\u0000 é\"", encoded)
        assertEquals(original, MiniJson.parse(encoded).asString())
    }

    @Test
    fun rejectsTrailingContent() {
        assertThrows(JsonException::class.java) { MiniJson.parse("{} x") }
        assertThrows(JsonException::class.java) { MiniJson.parse("1 2") }
    }

    @Test
    fun rejectsDuplicateKeys() {
        assertThrows(JsonException::class.java) { MiniJson.parse("""{"a":1,"a":2}""") }
    }

    @Test
    fun rejectsUnterminatedInput() {
        assertThrows(JsonException::class.java) { MiniJson.parse("""{"a":1""") }
        assertThrows(JsonException::class.java) { MiniJson.parse("[1,") }
        assertThrows(JsonException::class.java) { MiniJson.parse("\"abc") }
        assertThrows(JsonException::class.java) { MiniJson.parse("") }
    }

    @Test
    fun rejectsInvalidEscapesAndControlCharacters() {
        assertThrows(JsonException::class.java) { MiniJson.parse("\"a\\q\"") }
        assertThrows(JsonException::class.java) { MiniJson.parse("\"a\nb\"") }
        assertThrows(JsonException::class.java) { MiniJson.parse("\"\\u00\"") }
    }

    @Test
    fun rejectsInvalidLiteralsAndNumbers() {
        for (bad in listOf("tru", "nul", "truex", "-", "01", "1.", "1e", "+1", ".5")) {
            assertThrows(JsonException::class.java) { MiniJson.parse(bad) }
        }
    }

    @Test
    fun boundsNestingDepth() {
        val allowed = "[".repeat(MiniJson.MAX_DEPTH + 1) + "]".repeat(MiniJson.MAX_DEPTH + 1)
        MiniJson.parse(allowed)
        val tooDeep = "[".repeat(MiniJson.MAX_DEPTH + 2) + "]".repeat(MiniJson.MAX_DEPTH + 2)
        assertThrows(JsonException::class.java) { MiniJson.parse(tooDeep) }
    }

    @Test
    fun asLongRejectsNonIntegersAndOutOfRange() {
        assertThrows(JsonException::class.java) { MiniJson.parse("1.5").asLong() }
        assertThrows(JsonException::class.java) { MiniJson.parse("1e3").asLong() }
        assertThrows(JsonException::class.java) { MiniJson.parse("9223372036854775808").asLong() }
        assertThrows(JsonException::class.java) { MiniJson.parse("\"1\"").asLong() }
        assertThrows(JsonException::class.java) { MiniJson.parse("1").asString() }
    }
}
