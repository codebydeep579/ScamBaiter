package com.phishguard

/**
 * Canonicalises phone numbers so a reported number and an incoming call resolve to the same key.
 *
 * This is the single most breakage-prone piece of the call-screening feature: it runs on both sides
 * of the lookup — once before a number is written to the blocklist, once on every incoming call —
 * and any disagreement between those two paths fails **silently**, as a scam number that is present
 * in the list but never matches. There is no error, no log, nothing to notice; screening just
 * quietly stops working. That is why there is exactly one function and why it is unit-tested
 * against the raw formats a number realistically arrives in.
 *
 * Output is E.164-style: a leading `+`, then digits only.
 *
 * India is assumed only where the input genuinely lacks a country code, because that is this app's
 * primary market. A number that already carries a country code keeps it — nothing here rewrites
 * `+442079460958` into an Indian number.
 *
 * No Android imports, so it runs unchanged under plain JVM unit tests, matching [UrlNormalizer] and
 * [PublicSuffixList].
 */
object PhoneNormalizer {

    /** Country calling code assumed when an input has none. */
    const val DEFAULT_COUNTRY_CODE = "91"

    /** Indian mobile/landline subscriber numbers are 10 digits once the trunk prefix is dropped. */
    private const val NATIONAL_LENGTH = 10

    /** Everything that is decoration rather than part of the number. */
    private val SEPARATORS = charArrayOf(' ', '-', '(', ')', '.', ' ', '–', '—', '/')

    /**
     * @return the canonical form, or an empty string when [raw] contains no usable digits.
     *
     * Rules, in order:
     *  1. `+<digits>` is already E.164 — kept as is.
     *  2. `00<digits>` is the international access prefix — becomes `+<digits>`.
     *  3. `0<10 digits>` is an Indian trunk-prefixed number — becomes `+91<10 digits>`.
     *  4. Exactly 10 digits is a bare Indian subscriber number — becomes `+91<10 digits>`.
     *  5. `91<10 digits>` is India without the plus — becomes `+91<10 digits>`.
     *  6. Anything else is returned as digits with a leading `+`, so an unrecognised international
     *     format still normalises *consistently* on both the store and lookup sides. Consistency
     *     matters more here than correctness of the country guess.
     */
    fun normalize(raw: String?): String {
        if (raw.isNullOrBlank()) return ""

        val cleaned = clean(raw)
        if (cleaned.isEmpty()) return ""

        val hadPlus = cleaned.startsWith("+")
        val digits = if (hadPlus) cleaned.substring(1) else cleaned
        if (digits.isEmpty()) return ""

        // 1. already international
        if (hadPlus) return "+$digits"

        // 2. international access prefix
        if (digits.length > 2 && digits.startsWith("00")) {
            return "+${digits.substring(2)}"
        }

        // 3. national trunk prefix
        if (digits.length == NATIONAL_LENGTH + 1 && digits.startsWith("0")) {
            return "+$DEFAULT_COUNTRY_CODE${digits.substring(1)}"
        }

        // 4. bare subscriber number
        if (digits.length == NATIONAL_LENGTH) {
            return "+$DEFAULT_COUNTRY_CODE$digits"
        }

        // 5. country code without the plus
        if (digits.length == DEFAULT_COUNTRY_CODE.length + NATIONAL_LENGTH &&
            digits.startsWith(DEFAULT_COUNTRY_CODE)
        ) {
            return "+$digits"
        }

        // 6. unknown shape — consistent, even if the country guess is absent
        return "+$digits"
    }

    /**
     * True when [raw] normalises to something that could plausibly be dialled. Used to reject junk
     * before it reaches the blocklist, so a typo in the debug insert path fails loudly.
     */
    fun isPlausible(raw: String?): Boolean {
        val normalized = normalize(raw)
        val digits = normalized.removePrefix("+")
        return digits.length in MIN_DIGITS..MAX_DIGITS && digits.all { it.isDigit() }
    }

    /**
     * Pulls the number out of the `tel:` URI Telecom hands to a call-screening service, then
     * normalises it. Withheld/unknown numbers yield an empty string.
     */
    fun fromTelUri(uri: String?): String {
        if (uri.isNullOrBlank()) return ""
        val part = uri.substringAfter("tel:", uri)
        return normalize(percentDecode(part))
    }

    /**
     * Undoes percent-encoding before normalising.
     *
     * `Uri.toString()` on a tel: URI returns the *encoded* form, so a leading `+` arrives as `%2B`.
     * Without this, [clean] discards the `%` and the `B` but keeps the `2` as a digit, turning
     * `+919876543210` into `+2919876543210` — a value that is stable, plausible-looking, and
     * matches nothing. The failure is completely silent, which is what made it expensive.
     *
     * [ScamCallScreeningService] now reads `handle.schemeSpecificPart`, which is already decoded,
     * but this stays because the encoded form can still reach here from a log line, a shared
     * string, or a future caller that uses `toString()`.
     */
    private fun percentDecode(value: String): String {
        if (!value.contains('%')) return value
        return try {
            java.net.URLDecoder.decode(value, "UTF-8")
        } catch (_: Exception) {
            value
        }
    }

    private fun clean(raw: String): String {
        val sb = StringBuilder(raw.length)
        for ((index, ch) in raw.trim().withIndex()) {
            when {
                ch == '+' && index == 0 -> sb.append(ch)
                ch.isDigit() -> sb.append(ch)
                ch in SEPARATORS -> Unit
                // Anything else (letters, stray punctuation) is dropped rather than rejected: a
                // number pasted out of a message often carries invisible or decorative characters.
                else -> Unit
            }
        }
        return sb.toString()
    }

    private const val MIN_DIGITS = 7
    private const val MAX_DIGITS = 15 // E.164 maximum
}
