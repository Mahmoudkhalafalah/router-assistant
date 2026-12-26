package ra

/** Small JSON reader and writer, so the core needs no library on Android or on a desktop. */
class JsonException(m: String) : Exception(m)

typealias Obj = Map<String, Any?>

object Json {
    fun parse(text: String): Any? = Parser(text).run()

    @Suppress("UNCHECKED_CAST")
    fun obj(text: String): Obj = parse(text) as? Obj ?: throw JsonException("not an object")

    @Suppress("UNCHECKED_CAST")
    fun arr(text: String): List<Any?> = parse(text) as? List<Any?> ?: throw JsonException("not an array")

    fun str(v: Any?): String = StringBuilder().also { write(it, v) }.toString()

    private fun write(b: StringBuilder, v: Any?) {
        when (v) {
            null -> b.append("null")
            is String -> quote(b, v)
            is Boolean -> b.append(v)
            is Double -> if (v.isNaN() || v.isInfinite()) b.append("null") else if (v == Math.rint(v) && Math.abs(v) < 1e15) b.append(v.toLong()) else b.append(v)
            is Float -> write(b, v.toDouble())
            is Number -> b.append(v)
            is Enum<*> -> quote(b, v.name)
            is Map<*, *> -> {
                b.append('{'); var first = true
                for ((k, x) in v) { if (!first) b.append(','); first = false; quote(b, k.toString()); b.append(':'); write(b, x) }
                b.append('}')
            }
            is Iterable<*> -> {
                b.append('['); var first = true
                for (x in v) { if (!first) b.append(','); first = false; write(b, x) }
                b.append(']')
            }
            is Array<*> -> write(b, v.toList())
            else -> quote(b, v.toString())
        }
    }

    private fun quote(b: StringBuilder, s: String) {
        b.append('"')
        for (c in s) when {
            c == '"' -> b.append("\\\"")
            c == '\\' -> b.append("\\\\")
            c == '\n' -> b.append("\\n")
            c == '\r' -> b.append("\\r")
            c == '\t' -> b.append("\\t")
            // The two separators end a line inside a script, so they are escaped as well.
            c < ' ' || c == '\u2028' || c == '\u2029' || c == '<' -> b.append(String.format("\\u%04x", c.code))
            else -> b.append(c)
        }
        b.append('"')
    }

    private class Parser(val s: String) {
        var i = 0
        fun run(): Any? { val v = value(0); ws(); if (i != s.length) fail(); return v }
        fun fail(): Nothing = throw JsonException("bad JSON at $i")
        fun ws() { while (i < s.length && s[i] <= ' ' || i < s.length && s[i] == '\uFEFF') i++ }
        fun value(depth: Int): Any? {
            if (depth > 100) fail()
            ws(); if (i >= s.length) fail()
            return when (s[i]) {
                '{' -> {
                    i++; val m = LinkedHashMap<String, Any?>(); ws()
                    if (i < s.length && s[i] == '}') { i++; return m }
                    while (true) {
                        ws(); if (i >= s.length || s[i] != '"') fail()
                        val k = string(); ws(); if (i >= s.length || s[i++] != ':') fail()
                        m[k] = value(depth + 1); ws(); if (i >= s.length) fail()
                        when (s[i++]) { ',' -> {}; '}' -> return m; else -> fail() }
                    }
                    @Suppress("UNREACHABLE_CODE") m
                }
                '[' -> {
                    i++; val l = ArrayList<Any?>(); ws()
                    if (i < s.length && s[i] == ']') { i++; return l }
                    while (true) {
                        l += value(depth + 1); ws(); if (i >= s.length) fail()
                        when (s[i++]) { ',' -> {}; ']' -> return l; else -> fail() }
                    }
                    @Suppress("UNREACHABLE_CODE") l
                }
                '"' -> string()
                't' -> word("true", true); 'f' -> word("false", false); 'n' -> word("null", null)
                else -> number()
            }
        }
        fun <T> word(w: String, v: T): T { if (!s.startsWith(w, i)) fail(); i += w.length; return v }
        fun number(): Any {
            val a = i; while (i < s.length && s[i] in "+-0123456789.eE") i++
            val t = s.substring(a, i)
            return t.toLongOrNull() ?: t.toDoubleOrNull() ?: fail()
        }
        fun string(): String {
            i++; val b = StringBuilder()
            while (true) {
                if (i >= s.length) fail()
                val c = s[i++]
                if (c == '"') return b.toString()
                if (c != '\\') { b.append(c); continue }
                if (i >= s.length) fail()
                when (val e = s[i++]) {
                    'n' -> b.append('\n'); 't' -> b.append('\t'); 'r' -> b.append('\r')
                    'b' -> b.append('\b'); 'f' -> b.append('\u000c')
                    'u' -> { if (i + 4 > s.length) fail(); b.append((s.substring(i, i + 4).toIntOrNull(16) ?: fail()).toChar()); i += 4 }
                    else -> b.append(e) // lenient: some routers escape characters that need none
                }
            }
        }
    }
}

// Lenient readers: routers mix numbers, strings and booleans freely.
fun Obj.s(k: String): String? = this[k]?.let { if (it is String) it else if (it is Map<*, *> || it is List<*>) null else it.toString() }
fun Obj.l(k: String): Long? = when (val v = this[k]) { is Number -> v.toLong(); is String -> v.trim().toLongOrNull() ?: v.trim().toDoubleOrNull()?.toLong(); is Boolean -> if (v) 1 else 0; else -> null }
fun Obj.d(k: String): Double? = when (val v = this[k]) { is Number -> v.toDouble(); is String -> v.trim().toDoubleOrNull(); else -> null }
fun Obj.b(k: String): Boolean? = when (val v = this[k]) { is Boolean -> v; is Number -> v.toLong() != 0L; is String -> when (v.trim().lowercase()) { "1", "true", "on", "yes", "enable", "enabled" -> true; "0", "false", "off", "no", "disable", "disabled" -> false; else -> null }; else -> null }
@Suppress("UNCHECKED_CAST")
fun Obj.o(k: String): Obj? = this[k] as? Obj
@Suppress("UNCHECKED_CAST")
fun Obj.a(k: String): List<Any?>? = this[k] as? List<Any?>
@Suppress("UNCHECKED_CAST")
fun Obj.objs(k: String): List<Obj> = (this[k] as? List<Any?>)?.mapNotNull { it as? Obj } ?: emptyList()
