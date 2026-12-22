package com.phishguard

/**
 * Turning whatever arrived — an `ACTION_VIEW` data URI, a line of shared WhatsApp text, a
 * selected fragment from the text-selection menu — into a single URL string the engine can score.
 *
 * Pure Kotlin, no Android imports.
 */
object UrlNormalizer {

    /**
     * Matches URLs inside free text. Deliberately permissive on the scheme (so `hxxp://` style
     * defanging and bare hosts are still caught) and deliberately strict on the trailing
     * character, so sentence punctuation is not swallowed into the host.
     */
    private val URL_IN_TEXT = Regex(
        """(?i)\b(?:(?:https?|hxxps?)://|www\.)[^\s<>"'\]\)]+|""" +
            """\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+""" +
            """(?::\d{2,5})?(?:/[^\s<>"'\]\)]*)?"""
    )

    private val TRAILING_JUNK = setOf('.', ',', ';', ':', '!', '?', ')', ']', '}', '"', '\'', '>')

    /** Trim, strip zero-width characters, undo common defanging, and ensure a scheme. */
    fun normalize(input: String): String {
        var s = input.trim()
            .replace("​", "").replace("‌", "").replace("‍", "")
            .replace("﻿", "").replace(" ", " ")
            .trim()
        if (s.isEmpty()) return ""

        // Defanged forms people paste from security tools and chat groups.
        s = s.replace(Regex("(?i)^hxxp(s?)://"), "http$1://")
        s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")

        while (s.isNotEmpty() && s.last() in TRAILING_JUNK) s = s.dropLast(1)
        if (s.isEmpty()) return ""

        if (!s.contains("://")) {
            s = if (s.startsWith("upi:", ignoreCase = true)) s else "https://$s"
        }
        return s
    }

    /** The first URL-looking token in a block of free text, normalised. Empty when there is none. */
    fun firstUrlIn(text: String): String {
        val cleaned = text.replace(" ", " ")
        if (cleaned.trim().startsWith("upi:", ignoreCase = true)) return cleaned.trim()

        // A UPI intent embedded in shared text still wins — it is the higher-stakes payload.
        Regex("(?i)\\bupi://[^\\s<>\"']+").find(cleaned)?.let { return it.value }

        val match = URL_IN_TEXT.find(cleaned) ?: return ""
        return normalize(match.value)
    }

    /** Host of a URL without throwing. Empty when it cannot be determined. */
    fun hostOf(url: String): String = try {
        val normalised = normalize(url)
        java.net.URI(normalised).host?.lowercase()
            ?: normalised.substringAfter("://").substringBefore('/')
                .substringAfterLast('@').substringBefore(':').lowercase()
    } catch (_: Exception) {
        url.substringAfter("://").substringBefore('/')
            .substringAfterLast('@').substringBefore(':').lowercase()
    }

    /** True for the schemes the interceptor is allowed to hand to a browser. */
    fun isWebScheme(url: String): Boolean {
        val s = url.trim().lowercase()
        return s.startsWith("http://") || s.startsWith("https://")
    }
}
