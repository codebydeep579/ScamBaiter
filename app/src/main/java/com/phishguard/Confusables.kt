package com.phishguard

import java.text.Normalizer

/**
 * Homograph defence.
 *
 * The original engine flagged `xn--` and stopped there, which tells the user *that* a label is
 * internationalised but not *what it is pretending to be*. This decodes the punycode back to
 * Unicode and folds visually-confusable codepoints down to ASCII, producing a "skeleton" that
 * can be compared against the brand list.
 *
 *   xn--pypal-4ve  ->  pаypal (Cyrillic a)  ->  skeleton "paypal"  ->  exact brand hit
 *
 * Pure Kotlin, no Android imports — unit-testable on the JVM.
 */
object Confusables {

    /** Codepoints that render like an ASCII character in common UI fonts. */
    private val MAP: Map<Char, Char> = buildMap {
        // Cyrillic lookalikes
        put('а', 'a'); put('А', 'a')   // а А
        put('е', 'e'); put('Е', 'e')   // е Е
        put('о', 'o'); put('О', 'o')   // о О
        put('р', 'p'); put('Р', 'p')   // р Р
        put('с', 'c'); put('С', 'c')   // с С
        put('х', 'x'); put('Х', 'x')   // х Х
        put('у', 'y'); put('У', 'y')   // у У
        put('і', 'i'); put('І', 'i')   // і І
        put('ј', 'j'); put('Ј', 'j')   // ј Ј
        put('һ', 'h'); put('Н', 'h')   // һ Н
        put('ԁ', 'd'); put('Ԁ', 'd')   // ԁ Ԁ
        put('ԛ', 'q'); put('г', 'r')   // ԛ г
        put('в', 'b'); put('В', 'b')   // в В
        put('м', 'm'); put('М', 'm')   // м М
        put('к', 'k'); put('К', 'k')   // к К
        put('т', 't'); put('Т', 't')   // т Т
        put('ѕ', 's'); put('Ѕ', 's')   // ѕ Ѕ
        put('ґ', 'r'); put('є', 'e')   // ґ є

        // Greek lookalikes
        put('α', 'a'); put('Α', 'a')   // α Α
        put('ο', 'o'); put('Ο', 'o')   // ο Ο
        put('ρ', 'p'); put('Ρ', 'p')   // ρ Ρ
        put('ε', 'e'); put('Ε', 'e')   // ε Ε
        put('ι', 'i'); put('Ι', 'i')   // ι Ι
        put('ν', 'v'); put('Ν', 'n')   // ν Ν
        put('κ', 'k'); put('Κ', 'k')   // κ Κ
        put('τ', 't'); put('Τ', 't')   // τ Τ
        put('υ', 'u'); put('Υ', 'y')   // υ Υ
        put('χ', 'x'); put('Χ', 'x')   // χ Χ
        put('β', 'b'); put('Β', 'b')   // β Β
        put('η', 'n'); put('Η', 'h')   // η Η
        put('μ', 'u'); put('Μ', 'm')   // μ Μ
        put('γ', 'y'); put('Ω', 'w')   // γ Ω

        // Armenian / Cherokee / other scripts that show up in real homograph attacks
        put('հ', 'h'); put('ռ', 'n'); put('օ', 'o'); put('ց', 'g')
        put('Ꭰ', 'a'); put('Ꮐ', 'g'); put('Ꮮ', 'l'); put('Ᏼ', 'e')

        // Digit / punctuation substitutions used in plain-ASCII typosquats
        put('0', 'o'); put('1', 'l'); put('3', 'e'); put('4', 'a')
        put('5', 's'); put('6', 'g'); put('7', 't'); put('8', 'b')

        // Fullwidth Latin
        for (c in 'a'..'z') put(('ａ' + (c - 'a')), c)
        for (c in 'A'..'Z') put(('Ａ' + (c - 'A')), c)
    }

    /** True when [label] is an IDNA A-label (`xn--…`). */
    fun isPunycodeLabel(label: String): Boolean = label.startsWith("xn--", ignoreCase = true)

    /** True when any label of [host] is punycode. */
    fun hasPunycodeLabel(host: String): Boolean =
        host.split('.').any { isPunycodeLabel(it) }

    /**
     * Decode a single `xn--` label to Unicode. Returns [label] unchanged when it is not
     * punycode or cannot be decoded — never throws.
     */
    fun decodeLabel(label: String): String {
        if (!isPunycodeLabel(label)) return label
        return try {
            Punycode.decode(label.substring(4))
        } catch (_: Exception) {
            label
        }
    }

    /** Decode every punycode label in [host]. */
    fun decodeHost(host: String): String =
        host.split('.').joinToString(".") { decodeLabel(it) }

    /**
     * Fold a string to its confusable skeleton: decode punycode, strip accents, map lookalike
     * codepoints to ASCII, and drop anything that is not [a-z0-9].
     */
    fun skeleton(input: String): String {
        val decoded = decodeHost(input).lowercase()
        val stripped = Normalizer.normalize(decoded, Normalizer.Form.NFKD)
            .filter { !it.isMarkChar() }
        val sb = StringBuilder(stripped.length)
        for (ch in stripped) {
            val mapped = MAP[ch] ?: ch
            if (mapped in 'a'..'z') sb.append(mapped)
        }
        return sb.toString()
    }

    private fun Char.isMarkChar(): Boolean = when (Character.getType(this).toByte()) {
        Character.NON_SPACING_MARK,
        Character.COMBINING_SPACING_MARK,
        Character.ENCLOSING_MARK -> true
        else -> false
    }
}

/**
 * Minimal RFC 3492 punycode decoder.
 *
 * Android's `java.net.IDN` exists, but it throws on malformed input and applies extra IDNA
 * validation that rejects exactly the hostile labels we most want to inspect. A local decoder
 * keeps this class pure-JVM and lets us look at attacker-controlled input without exceptions.
 */
internal object Punycode {
    private const val BASE = 36
    private const val TMIN = 1
    private const val TMAX = 26
    private const val SKEW = 38
    private const val DAMP = 700
    private const val INITIAL_BIAS = 72
    private const val INITIAL_N = 0x80

    fun decode(input: String): String {
        var n = INITIAL_N
        var i = 0
        var bias = INITIAL_BIAS
        val output = StringBuilder()

        val delimiter = input.lastIndexOf('-')
        if (delimiter > 0) {
            for (idx in 0 until delimiter) {
                val c = input[idx]
                require(c.code < 0x80) { "non-basic codepoint in literal portion" }
                output.append(c)
            }
        }

        var index = if (delimiter > 0) delimiter + 1 else 0
        while (index < input.length) {
            val oldi = i
            var w = 1
            var k = BASE
            while (true) {
                require(index < input.length) { "truncated punycode" }
                val digit = digitOf(input[index]); index++
                require(digit >= 0) { "bad punycode digit" }
                i += digit * w
                val t = when {
                    k <= bias + TMIN -> TMIN
                    k >= bias + TMAX -> TMAX
                    else -> k - bias
                }
                if (digit < t) break
                w *= (BASE - t)
                k += BASE
            }
            bias = adapt(i - oldi, output.length + 1, oldi == 0)
            n += i / (output.length + 1)
            i %= (output.length + 1)
            output.insert(i, n.toChar())
            i++
        }
        return output.toString()
    }

    private fun adapt(delta: Int, numPoints: Int, first: Boolean): Int {
        var d = if (first) delta / DAMP else delta / 2
        d += d / numPoints
        var k = 0
        while (d > ((BASE - TMIN) * TMAX) / 2) {
            d /= (BASE - TMIN)
            k += BASE
        }
        return k + (((BASE - TMIN + 1) * d) / (d + SKEW))
    }

    private fun digitOf(c: Char): Int = when (c) {
        in 'a'..'z' -> c - 'a'
        in 'A'..'Z' -> c - 'A'
        in '0'..'9' -> c - '0' + 26
        else -> -1
    }
}
