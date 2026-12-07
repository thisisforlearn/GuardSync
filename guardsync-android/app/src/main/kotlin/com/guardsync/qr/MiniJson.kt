package com.guardsync.qr

/**
 * Minimal, strict JSON reader + deterministic writer, pure Kotlin (no `org.json`, no reflection).
 *
 * Used only for the *sealed* pairing payload schema. Not a general-purpose JSON library, but the
 * parser accepts arbitrary well-formed JSON into [Json]; [MAX_DEPTH] bounds recursion (DoS).
 * Nothing here logs; parsed values are never printed. No secrets are retained.
 */
sealed class Json {
    object JNull : Json()
    data class JBool(val value: Boolean) : Json()
    /** Number kept as raw text; use [asLong] (throws on invalid grammar, fraction/exponent, or overflow). */
    data class JNum(val raw: String) : Json()
    data class JStr(val value: String) : Json()
    class JArr(val items: List<Json>) : Json()
    class JObj(val entries: Map<String, Json>) : Json() {
        operator fun get(key: String): Json? = entries[key]
    }

    fun asString(): String = (this as? JStr)?.value ?: throw JsonException("expected JSON string")
    fun asLong(): Long {
        val n = this as? JNum ?: throw JsonException("expected JSON number")
        // Validate the raw text against the JSON number grammar first: a hand-built JNum could
        // otherwise smuggle in '+1', leading zeros or Unicode digits that toLongOrNull accepts.
        if (!isValidJsonNumber(n.raw)) throw JsonException("not a JSON number")
        return n.raw.toLongOrNull() ?: throw JsonException("number out of Long range: not an integer")
    }
}

/** JSON number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`, ASCII only. */
private fun isValidJsonNumber(raw: String): Boolean {
    if (raw.isEmpty()) return false
    var i = 0
    if (raw[i] == '-') { i++; if (i >= raw.length) return false }
    when {
        raw[i] == '0' -> i++
        raw[i] in '1'..'9' -> {
            i++
            while (i < raw.length && raw[i] in '0'..'9') i++
        }
        else -> return false
    }
    if (i < raw.length && raw[i] == '.') {
        i++
        if (i >= raw.length || raw[i] !in '0'..'9') return false
        while (i < raw.length && raw[i] in '0'..'9') i++
    }
    if (i < raw.length && (raw[i] == 'e' || raw[i] == 'E')) {
        i++
        if (i < raw.length && (raw[i] == '+' || raw[i] == '-')) i++
        if (i >= raw.length || raw[i] !in '0'..'9') return false
        while (i < raw.length && raw[i] in '0'..'9') i++
    }
    return i == raw.length
}

class JsonException(message: String) : Exception(message)

object MiniJson {

    const val MAX_DEPTH = 128

    // ---------- deterministic writer ----------

    /**
     * True iff [s] is well-formed UTF-16: every surrogate is part of a high+low pair.
     * The parser rejects lone surrogates, so writers must reject them too.
     */
    fun isWellFormedUtf16(s: CharSequence): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length || !Character.isLowSurrogate(s[i + 1])) return false
                i += 2
            } else if (Character.isLowSurrogate(c)) {
                return false
            } else {
                i++
            }
        }
        return true
    }

    /** @throws JsonException if [s] contains a lone surrogate. */
    internal fun requireWellFormedUtf16(s: CharSequence) {
        if (!isWellFormedUtf16(s)) throw JsonException("lone surrogate in string")
    }

    /**
     * Escape a string per RFC 8259. Output is always valid JSON string content.
     * @throws JsonException if [s] contains a lone surrogate (never emitted raw).
     */
    fun escape(s: String): String {
        requireWellFormedUtf16(s)
        val sb = StringBuilder(s.length + 8)
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c < ' ') sb.append("\\u").append(c.code.toString(16).padStart(4, '0')) else sb.append(c)
            }
        }
        return sb.toString()
    }

    fun quoted(s: String): String = "\"" + escape(s) + "\""

    // ---------- strict parser ----------

    fun parse(text: String): Json {
        val p = Parser(text)
        p.skipWs()
        val v = p.parseValue(0)
        p.skipWs()
        if (p.pos != text.length) throw JsonException("trailing content at index ${p.pos}")
        return v
    }

    private class Parser(val s: String) {
        var pos = 0

        fun skipWs() {
            while (pos < s.length) {
                when (s[pos]) {
                    ' ', '\t', '\n', '\r' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(depth: Int): Json {
            if (depth > MAX_DEPTH) throw JsonException("JSON nesting too deep")
            if (pos >= s.length) throw JsonException("unexpected end of input")
            return when (s[pos]) {
                '{' -> parseObject(depth)
                '[' -> parseArray(depth)
                '"' -> Json.JStr(parseString())
                't' -> { expect("true"); Json.JBool(true) }
                'f' -> { expect("false"); Json.JBool(false) }
                'n' -> { expect("null"); Json.JNull }
                else -> parseNumber()
            }
        }

        private fun expect(word: String) {
            if (!s.regionMatches(pos, word, 0, word.length)) throw JsonException("invalid literal at $pos")
            pos += word.length
        }

        private fun parseObject(depth: Int): Json {
            pos++ // '{'
            val map = LinkedHashMap<String, Json>()
            skipWs()
            if (pos < s.length && s[pos] == '}') { pos++; return Json.JObj(map) }
            while (true) {
                skipWs()
                if (pos >= s.length || s[pos] != '"') throw JsonException("expected object key at $pos")
                val key = parseString()
                skipWs()
                if (pos >= s.length || s[pos] != ':') throw JsonException("expected ':' at $pos")
                pos++
                skipWs()
                val value = parseValue(depth + 1)
                if (map.put(key, value) != null) throw JsonException("duplicate object key")
                skipWs()
                if (pos >= s.length) throw JsonException("unterminated object")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> { pos++; return Json.JObj(map) }
                    else -> throw JsonException("expected ',' or '}' at $pos")
                }
            }
        }

        private fun parseArray(depth: Int): Json {
            pos++ // '['
            val items = ArrayList<Json>()
            skipWs()
            if (pos < s.length && s[pos] == ']') { pos++; return Json.JArr(items) }
            while (true) {
                skipWs()
                items.add(parseValue(depth + 1))
                skipWs()
                if (pos >= s.length) throw JsonException("unterminated array")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> { pos++; return Json.JArr(items) }
                    else -> throw JsonException("expected ',' or ']' at $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // opening quote
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos]
                when {
                    c == '"' -> { pos++; requireWellFormedUtf16(sb); return sb.toString() }
                    c == '\\' -> {
                        pos++
                        if (pos >= s.length) throw JsonException("unterminated escape")
                        when (val e = s[pos]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 >= s.length) throw JsonException("short \\u escape")
                                var code = 0
                                for (i in 1..4) {
                                    val h = s[pos + i]
                                    val digit = when (h) {
                                        in '0'..'9' -> h - '0'
                                        in 'a'..'f' -> h - 'a' + 10
                                        in 'A'..'F' -> h - 'A' + 10
                                        else -> throw JsonException("bad \\u escape")
                                    }
                                    code = (code shl 4) or digit
                                }
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> throw JsonException("invalid escape '\\$e'")
                        }
                        pos++
                    }
                    c < ' ' -> throw JsonException("unescaped control char in string")
                    else -> { sb.append(c); pos++ }
                }
            }
            throw JsonException("unterminated string")
        }

        /** JSON numbers are ASCII only: Unicode digits (e.g. Arabic-Indic) are rejected. */
        private fun asciiDigit(c: Char): Boolean = c in '0'..'9'

        private fun parseNumber(): Json {
            val start = pos
            if (pos < s.length && s[pos] == '-') pos++
            if (pos >= s.length || !asciiDigit(s[pos])) throw JsonException("invalid number at $start")
            if (s[pos] == '0') pos++ else while (pos < s.length && asciiDigit(s[pos])) pos++
            if (pos < s.length && s[pos] == '.') {
                pos++
                if (pos >= s.length || !asciiDigit(s[pos])) throw JsonException("invalid fraction")
                while (pos < s.length && asciiDigit(s[pos])) pos++
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                if (pos >= s.length || !asciiDigit(s[pos])) throw JsonException("invalid exponent")
                while (pos < s.length && asciiDigit(s[pos])) pos++
            }
            return Json.JNum(s.substring(start, pos))
        }
    }
}
