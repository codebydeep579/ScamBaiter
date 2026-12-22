package com.phishguard

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader

/**
 * Public Suffix List lookup, replacing the old hardcoded `commonRegistryTlds` heuristic.
 *
 * The bundled asset (`assets/public_suffix_list.dat`) is the full list — ICANN and PRIVATE
 * sections both. Keeping the private section is deliberate for a phishing tool: it makes
 * `attacker.github.io`, `paytm-refund.web.app` and friends resolve to their own registrable
 * domain rather than collapsing to `github.io` / `web.app`, so blocklisting and whitelisting
 * work per-site instead of per-host-provider.
 *
 * This class is pure Kotlin with no Android imports, so the same code runs under unit tests.
 * Nothing here touches the network.
 */
class PublicSuffixList private constructor(
    private val rules: Set<String>,
    private val wildcards: Set<String>,
    private val exceptions: Set<String>
) {

    val size: Int get() = rules.size + wildcards.size + exceptions.size

    /**
     * The public suffix (eTLD) of [host], e.g. `co.in` for `irctc.co.in`.
     * Unknown TLDs fall back to the implicit `*` rule and return the last label.
     */
    fun publicSuffixOf(host: String): String {
        val clean = normalise(host)
        if (clean.isEmpty()) return ""
        val labels = clean.split('.')

        // Exception rules (!foo.bar) win outright over everything else.
        for (i in labels.indices) {
            val candidate = labels.subList(i, labels.size).joinToString(".")
            if (exceptions.contains(candidate)) {
                return labels.subList(i + 1, labels.size).joinToString(".")
            }
        }

        // Longest matching normal or wildcard rule.
        for (i in labels.indices) {
            val candidate = labels.subList(i, labels.size).joinToString(".")
            if (rules.contains(candidate)) return candidate
            if (i < labels.size - 1) {
                val parent = labels.subList(i + 1, labels.size).joinToString(".")
                if (wildcards.contains(parent)) return candidate
            }
        }

        return labels.last()
    }

    /**
     * The registrable domain (eTLD+1) of [host].
     *
     * `paypal.com.secure-login.ru` -> `secure-login.ru`   (not `paypal.com`)
     * `irctc.co.in`                -> `irctc.co.in`
     * `www.a.b.example.co.uk`      -> `example.co.uk`
     *
     * If [host] is itself a public suffix, or is an IP literal, it is returned unchanged.
     */
    fun registrableDomain(host: String): String {
        val clean = normalise(host)
        if (clean.isEmpty()) return ""
        if (isIpLiteral(clean)) return clean

        val suffix = publicSuffixOf(clean)
        if (suffix.isEmpty() || suffix == clean) return clean

        val labels = clean.split('.')
        val suffixLabelCount = suffix.split('.').size
        if (labels.size <= suffixLabelCount) return clean
        return labels.subList(labels.size - suffixLabelCount - 1, labels.size).joinToString(".")
    }

    /** The single label to the left of the public suffix — `secure-login`, `irctc`, `example`. */
    fun primaryLabelOf(host: String): String {
        val registrable = registrableDomain(host)
        if (registrable.isEmpty()) return ""
        if (isIpLiteral(registrable)) return registrable
        val suffix = publicSuffixOf(registrable)
        if (suffix.isEmpty() || suffix == registrable) return registrable.substringBefore('.')
        return registrable.removeSuffix(".$suffix")
    }

    private fun normalise(host: String): String =
        host.trim().lowercase().removeSuffix(".").removePrefix(".")

    private fun isIpLiteral(host: String): Boolean =
        IPV4.matches(host) || host.startsWith("[") || host.contains(':')

    companion object {
        private val IPV4 = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")

        /** Minimal fallback used when the bundled asset cannot be read. */
        private val FALLBACK = listOf(
            "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "co", "us",
            "uk", "in", "ru", "cn", "jp", "de", "fr", "au", "ca", "br", "tk", "ml", "ga", "cf",
            "gq", "xyz", "top", "icu", "vip", "buzz", "click", "work", "men", "loan", "win",
            "bid", "date", "racing", "stream", "download", "zip", "mov", "fit", "xin", "su",
            "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in",
            "gov.in", "nic.in", "res.in", "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk",
            "com.au", "net.au", "org.au", "co.jp", "com.br", "com.cn", "co.za", "com.sg"
        )

        @Volatile
        private var cached: PublicSuffixList? = null

        /**
         * Parse a PSL data file. Comment lines (`//`) and blanks are skipped. The stream is closed.
         */
        fun parse(input: InputStream): PublicSuffixList {
            val rules = HashSet<String>(12000)
            val wildcards = HashSet<String>(256)
            val exceptions = HashSet<String>(32)
            BufferedReader(InputStreamReader(input, Charsets.UTF_8)).use { reader ->
                reader.forEachLine { raw ->
                    val line = raw.trim()
                    if (line.isEmpty() || line.startsWith("//")) return@forEachLine
                    when {
                        line.startsWith("!") -> exceptions.add(line.substring(1).lowercase())
                        line.startsWith("*.") -> wildcards.add(line.substring(2).lowercase())
                        else -> rules.add(line.lowercase())
                    }
                }
            }
            return PublicSuffixList(rules, wildcards, exceptions)
        }

        fun fromRules(lines: List<String>): PublicSuffixList =
            parse(lines.joinToString("\n").byteInputStream())

        /** The fallback list, used before [install] runs or if the asset is missing. */
        fun fallback(): PublicSuffixList = fromRules(FALLBACK)

        /**
         * Publish a parsed list for [PhishingEngine] and friends to use. Called once from
         * `ScamBaiterApp` on a background thread; until then, [current] returns the fallback.
         */
        fun install(list: PublicSuffixList) {
            cached = list
        }

        fun current(): PublicSuffixList = cached ?: synchronized(this) {
            cached ?: fallback().also { cached = it }
        }

        fun isInstalled(): Boolean = cached != null && (cached?.size ?: 0) > FALLBACK.size
    }
}
