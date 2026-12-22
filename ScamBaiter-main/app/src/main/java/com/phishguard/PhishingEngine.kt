package com.phishguard

import java.net.URI
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min

/**
 * Offline URL risk scorer.
 *
 * Everything that shipped is still here and still weighted the same: the brand list with
 * Levenshtein distance and its cache, Shannon entropy, punycode/IDN detection, raw-IP detection,
 * the high-risk TLD list, subdomain counting, the shortener list, `@`-in-URL detection, the
 * urgency-keyword match, and the standardised 12-feature logistic model. `verifyUrl(String)`
 * returns the same [Result] with the same field order and the same *safety* score semantics
 * (100 = safest).
 *
 * What is new:
 *  - the whitelist compares the **registrable domain (eTLD+1)** from the bundled Public Suffix
 *    List instead of a suffix match against a bare brand list;
 *  - the brand table is brand -> canonical domain and covers Indian brands (see [Brands]);
 *  - punycode labels are decoded and folded to a confusable skeleton, so a homograph is matched
 *    against the brand it imitates rather than merely flagged as "internationalised";
 *  - a few signals that are effectively never legitimate (credentials in the authority, raw IP
 *    over cleartext, a brand homograph) raise a **floor** under the risk score rather than just
 *    adding weight, because additive scoring let them land in SUSPICIOUS;
 *  - findings carry machine-readable codes for threat-intel reporting;
 *  - optional hooks for the local blocklist and RDAP domain age, both non-blocking.
 *
 * No Android imports, no I/O, no network — this class runs unchanged under JVM unit tests and is
 * safe to call on the hot path.
 */
object PhishingEngine {

    // ------------------------------------------------------------------
    // Public API (unchanged shape)
    // ------------------------------------------------------------------

    data class Result(
        val url: String,
        val domain: String,
        val isSafe: Boolean,
        val score: Int,
        val rating: String,
        val warnings: List<String>,
        /** Machine-readable codes for the same findings, for §8 reporting. Added, defaulted. */
        val reasons: List<String> = emptyList(),
        /**
         * The same findings again, but as a code plus the values that were interpolated into the
         * English text. This is what makes the warning screens translatable: the UI can look up a
         * localized template by [Detail.code] and format it with [Detail.args] instead of showing
         * [warnings], which is English baked in at scoring time.
         *
         * Defaulted, so every existing caller and test still compiles.
         */
        val details: List<Detail> = emptyList()
    ) {
        /** 0..100 where 100 is maximally dangerous. The inverse of [score]. */
        val riskScore: Int get() = 100 - score

        val riskLevel: RiskLevel get() = RiskLevel.fromRating(rating)
    }

    /** A hit from the local, Room-backed blocklist. Declared here to keep the engine dependency-free. */
    data class BlocklistHit(
        val value: String,
        val verdict: String,
        val reportCount: Int
    )

    /**
     * One finding, stripped of language. [args] holds the values the English message interpolated,
     * in the order a localized template expects them (`%1$s`, `%2$s`, …).
     *
     * Pure data with no Android types, so it crosses into the UI layer without dragging the engine
     * out of plain-JVM testability.
     */
    data class Detail(
        val code: String,
        val args: List<String> = emptyList()
    )

    /** One triggered signal. */
    private data class Finding(
        val code: String,
        val weight: Int,
        val message: String,
        val floor: Int = 0,
        val args: List<String> = emptyList()
    )

    // ------------------------------------------------------------------
    // Preserved data
    // ------------------------------------------------------------------

    /** Kept for source compatibility; the authoritative table is [Brands.BRAND_DOMAINS]. */
    @JvmField
    val TOP_BRANDS: List<String> = Brands.TOP_BRANDS

    @JvmField
    val SHORTENERS: List<String> = listOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "bit.do", "mcaf.ee", "su.pr", "rebrand.ly"
    )

    @JvmField
    val SUSPICIOUS_TLDS: List<String> = listOf(
        "zip", "mov", "fit", "top", "tk", "ml", "ga", "cf", "gq", "work", "click",
        "download", "racing", "stream", "win", "bid", "vip", "xyz", "ru", "cn", "su",
        "buzz", "date", "icu", "loan", "men", "xin"
    )

    @JvmField
    val SENSITIVE_WORDS: List<String> = listOf(
        "confirm", "account", "banking", "secure", "login", "signin", "verify", "webscr",
        "ebayisapi", "update", "password", "credential", "wallet", "auth", "recover",
        "claim", "free", "gift", "award"
    )

    private val levenshteinCache = HashMap<String, Int>()
    private val ipPattern = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")

    private const val ENTROPY_THRESHOLD = 4.1
    private const val ENTROPY_MIN_LENGTH = 8

    /** How far the logistic model may push the risk above the rule score. See the combine step. */
    private const val ML_ESCALATION_CAP = 20

    // Reason codes
    const val R_INSECURE_HTTP = "INSECURE_HTTP"
    const val R_IP_DOMAIN = "IP_DOMAIN"
    const val R_SHORTENED = "SHORTENED_LINK"
    const val R_BRAND_SPOOF = "BRAND_SPOOF"
    const val R_TYPOSQUAT = "TYPOSQUAT"
    const val R_HOMOGRAPH_BRAND = "HOMOGRAPH_BRAND"
    const val R_URGENCY = "URGENCY_KEYWORDS"
    const val R_RANDOM_DOMAIN = "RANDOM_DOMAIN"
    const val R_SUBDOMAINS = "EXCESSIVE_SUBDOMAINS"
    const val R_AT_SYMBOL = "AT_REDIRECT"
    const val R_PUNYCODE = "IDN_HOMOGRAPH"
    const val R_RISKY_TLD = "NEW_TLD"
    const val R_NEW_DOMAIN = "NEWLY_REGISTERED"
    const val R_BLOCKLIST = "COMMUNITY_BLOCKLIST"

    // ------------------------------------------------------------------
    // Non-blocking hooks, injected by the app layer
    // ------------------------------------------------------------------

    /**
     * Local blocklist lookup. Must be an in-memory/indexed read — it runs on the hot path.
     * Receives `(host, registrableDomain)`.
     */
    @Volatile
    @JvmField
    var blocklistLookup: ((String, String) -> BlocklistHit?)? = null

    /**
     * Age of a registrable domain in days, or null when unknown.
     *
     * MUST return from cache without blocking; it is called on the hot path. The RDAP fetch that
     * populates that cache is opt-in and happens off the hot path — see [RdapClient].
     */
    @Volatile
    @JvmField
    var domainAgeDaysProvider: ((String) -> Int?)? = null

    // ------------------------------------------------------------------
    // Entry point
    // ------------------------------------------------------------------

    fun verifyUrl(urlString: String): Result {
        val trimmed = urlString.trim()
        if (trimmed.isEmpty()) {
            return Result(trimmed, "", true, 100, "SAFE", listOf("Empty URL"))
        }

        // ---- parse -------------------------------------------------------
        var hostname = ""
        var path = ""
        var isHttps = false
        var validUrl = false

        try {
            var urlToParse = trimmed
            if (!urlToParse.startsWith("http://", ignoreCase = true) &&
                !urlToParse.startsWith("https://", ignoreCase = true)
            ) {
                urlToParse = "https://$urlToParse"
            }
            val parsed = URI(urlToParse)
            hostname = parsed.host?.lowercase() ?: ""
            path = parsed.path ?: ""
            isHttps = (parsed.scheme?.lowercase() ?: "") == "https"
            validUrl = true
            if (hostname.isEmpty()) {
                // URI accepted the string but found no authority (e.g. "https://" alone).
                hostname = fallbackHost(trimmed)
            }
        } catch (_: Exception) {
            val parts = trimmed.split("/")
            hostname = parts.firstOrNull()?.lowercase() ?: ""
            if (parts.size > 1) path = trimmed.substring(hostname.length)
            isHttps = trimmed.startsWith("https://", ignoreCase = true)
            validUrl = false
        }

        val psl = PublicSuffixList.current()
        val isIp = hostname.isNotEmpty() && ipPattern.matches(hostname)
        val registrable = if (hostname.isEmpty() || isIp) hostname else psl.registrableDomain(hostname)

        // ---- 0. community blocklist short-circuits everything -------------
        blocklistLookup?.invoke(hostname, registrable)?.let { hit ->
            return Result(
                url = trimmed,
                domain = hostname,
                isSafe = false,
                score = 0,
                rating = RiskLevel.DANGEROUS.name,
                warnings = listOf(
                    "• Reported by ${hit.reportCount} other users. " +
                        "This ${if (hit.value.contains('@')) "UPI ID" else "site"} is on the " +
                        "ScamBaiter community blocklist (${hit.verdict.replace('_', ' ').lowercase()})."
                ),
                reasons = listOf(R_BLOCKLIST),
                details = listOf(
                    Detail(
                        R_BLOCKLIST,
                        listOf(
                            hit.reportCount.toString(),
                            if (hit.value.contains('@')) "UPI" else "SITE",
                            hit.verdict.replace('_', ' ').lowercase()
                        )
                    )
                )
            )
        }

        // ---- 1. whitelist: exact registrable domain, never a substring ----
        if (isWhitelisted(registrable) && isHttps) {
            return Result(trimmed, hostname, true, 100, "SAFE", emptyList())
        }

        // ---- 2. features for the logistic model --------------------------
        val lowerUrl = trimmed.lowercase()
        val sensitiveWordsCount = SENSITIVE_WORDS.sumOf { countOccurrences(lowerUrl, it) }
        val nbDots = countOccurrences(trimmed, ".")
        val hasAtSymbol = trimmed.contains("@")

        val features = mapOf(
            "url_length" to trimmed.length.toDouble(),
            "valid_url" to (if (validUrl) 1.0 else 0.0),
            "at_symbol" to (if (hasAtSymbol) 1.0 else 0.0),
            "sensitive_words_count" to sensitiveWordsCount.toDouble(),
            "path_length" to path.length.toDouble(),
            "isHttps" to (if (isHttps) 1.0 else 0.0),
            "nb_dots" to nbDots.toDouble(),
            "nb_hyphens" to countOccurrences(trimmed, "-").toDouble(),
            "nb_and" to countOccurrences(trimmed, "&").toDouble(),
            "nb_or" to countOccurrences(trimmed, "|").toDouble(),
            "nb_www" to countOccurrences(lowerUrl, "www").toDouble(),
            "nb_com" to countOccurrences(lowerUrl, "com").toDouble(),
            "nb_underscore" to countOccurrences(trimmed, "_").toDouble()
        )
        val mlRisk = (100 * mlProbability(features)).toInt()

        // ---- 3. rules ----------------------------------------------------
        val findings = ArrayList<Finding>(8)

        if (!isHttps) {
            findings += Finding(
                R_INSECURE_HTTP, 20,
                "• Insecure Connection: The link uses unencrypted HTTP protocol."
            )
        }

        if (isIp) {
            findings += Finding(
                R_IP_DOMAIN, 35,
                "• IP Domain: Uses raw numerical IP address instead of domain name.",
                floor = if (!isHttps) 75 else 0
            )
        }

        if (isShortener(hostname)) {
            findings += Finding(
                R_SHORTENED, 20,
                "• Masked Link: Uses a link shortener to hide destination website.",
                floor = 40
            )
        }

        if (!isIp && hostname.isNotEmpty()) {
            detectBrandImpersonation(hostname, registrable)?.let { findings += it }
        }

        if (sensitiveWordsCount > 0) {
            findings += Finding(
                R_URGENCY, 15,
                "• Deceptive Keywords: URL paths use security/urgency words to trick you."
            )
        }

        if (!isIp && hostname.isNotEmpty()) {
            val primaryName = extractPrimaryDomainName(hostname)
            if (primaryName.length > ENTROPY_MIN_LENGTH &&
                calculateShannonEntropy(primaryName) > ENTROPY_THRESHOLD
            ) {
                findings += Finding(
                    R_RANDOM_DOMAIN, 15,
                    "• Random Generated Domain: Characters in domain look scripted/random."
                )
            }
        }

        val hostLabels = if (hostname.isEmpty()) 0 else hostname.split('.').size
        if (nbDots > 4 || hostLabels > 5) {
            // Original weight, plus an escalator: stacking labels is how a brand name gets
            // parked far to the left of the part that actually decides where you land.
            val depthBonus = if (hostLabels > 5) min(25, (hostLabels - 5) * 10) else 0
            findings += Finding(
                R_SUBDOMAINS, 15 + depthBonus,
                "• Excessive Subdomains: Domain stacks nested parts to mask target."
            )
        }

        if (hasAtSymbol) {
            // Credentials in the authority are essentially never legitimate in a tapped link,
            // and every browser renders the part after the @ as the real destination.
            findings += Finding(
                R_AT_SYMBOL, 30,
                "• Deceptive Credentials: URL uses '@' to force browser redirection.",
                floor = 75
            )
        }

        if (Confusables.hasPunycodeLabel(hostname)) {
            val decoded = Confusables.decodeHost(hostname)
            findings += Finding(
                R_PUNYCODE, 60,
                "• IDN Homograph Attack: Obfuscates text using Cyrillic/non-English script " +
                    "mappings. This address really reads '$decoded'.",
                args = listOf(decoded)
            )
        }

        if (!isIp && hostname.isNotEmpty()) {
            val tld = hostname.split('.').last()
            if (SUSPICIOUS_TLDS.contains(tld)) {
                findings += Finding(
                    R_RISKY_TLD, 20,
                    "• High-Risk Domain TLD: The extension '.$tld' is statistically associated " +
                        "with malware and spam.",
                    args = listOf(tld)
                )
            }
        }

        if (!isIp && registrable.isNotEmpty()) {
            val ageDays = domainAgeDaysProvider?.invoke(registrable)
            if (ageDays != null && ageDays in 0..29) {
                findings += Finding(
                    R_NEW_DOMAIN, 30,
                    "• Brand New Domain: Registered $ageDays day${if (ageDays == 1) "" else "s"} " +
                        "ago. Almost every phishing site is less than a month old.",
                    floor = 70,
                    args = listOf(ageDays.toString())
                )
            }
        }

        // ---- 4. combine --------------------------------------------------
        val ruleRisk = findings.sumOf { it.weight }
        val floor = findings.maxOfOrNull { it.floor } ?: 0

        var risk = if (findings.isEmpty()) {
            // Unchanged: with no rule evidence the model is only allowed to whisper.
            min(mlRisk, 20)
        } else {
            // Was `max(ruleRisk, mlRisk)`. Measured against the shipped constants, this model
            // returns 84-99 for *every* well-formed URL — google.com scores 94, Wikipedia 95,
            // bit.ly 93 — because `valid_url` carries weight +1.68 at z≈1.6 and dominates the
            // sum. Taking a raw max therefore pinned every link with any finding at 90+, which
            // erased the SUSPICIOUS band: a bare shortener came out DANGEROUS.
            //
            // The model is kept and its constants are untouched, but it is now bounded to
            // escalating the rule score rather than replacing it. Retraining it (and dropping
            // `valid_url`, which is a dataset artefact rather than a signal) is the real fix.
            max(ruleRisk, min(mlRisk, ruleRisk + ML_ESCALATION_CAP))
        }
        risk = max(risk, floor)
        risk = min(max(risk, 0), 100)

        val safetyScore = 100 - risk
        val level = RiskLevel.fromRisk(risk)

        return Result(
            url = trimmed,
            domain = hostname,
            isSafe = level == RiskLevel.SAFE,
            score = safetyScore,
            rating = level.name,
            warnings = findings.map { it.message },
            reasons = findings.map { it.code },
            details = findings.map { Detail(it.code, it.args) }
        )
    }

    // ------------------------------------------------------------------
    // Checks
    // ------------------------------------------------------------------

    /**
     * The registrable domain must **equal** a canonical brand domain. A substring or suffix test
     * here is what lets `paypal.com.secure-login.ru` past a whitelist.
     */
    fun isWhitelisted(registrableDomain: String): Boolean =
        registrableDomain.isNotEmpty() && Brands.CANONICAL_DOMAINS.contains(registrableDomain)

    fun isShortener(hostname: String): Boolean =
        SHORTENERS.any { hostname == it || hostname.endsWith(".$it") }

    private fun detectBrandImpersonation(hostname: String, registrable: String): Finding? {
        val segments = Brands.segmentsOf(hostname)

        // (a) whole-segment match: sbi-kyc-update.top, paytm-refund.xyz, secure-irctc.in
        for ((token, canonical) in Brands.BRAND_DOMAINS) {
            if (segments.contains(token) && registrable != canonical) {
                return brandSpoofFinding(token)
            }
        }

        // (b) substring match, preserved from the original engine but restricted to tokens long
        //     enough that it cannot fire on an unrelated word ("sbi" inside "usbistro").
        for ((token, canonical) in Brands.BRAND_DOMAINS) {
            if (token.length >= Brands.MIN_LENGTH_FOR_SUBSTRING_MATCH &&
                hostname.contains(token) && registrable != canonical
            ) {
                return brandSpoofFinding(token)
            }
        }

        // (c) homograph: fold the primary label to its confusable skeleton and look it up.
        val primaryName = extractPrimaryDomainName(hostname)
        for (candidate in (segments + primaryName).distinct()) {
            val skeleton = Confusables.skeleton(candidate)
            if (skeleton.isEmpty()) continue
            val token = Brands.SKELETON_INDEX[skeleton] ?: continue
            val canonical = Brands.canonicalFor(token) ?: continue
            if (registrable == canonical) continue
            // Only interesting when the raw text differs from the skeleton — otherwise (a)/(b)
            // already covered it as a plain segment match.
            if (candidate.lowercase() == skeleton) continue
            return Finding(
                R_HOMOGRAPH_BRAND, 50,
                "• Lookalike Brand: '$candidate' is a visual imitation of '$token' " +
                    "($canonical) built from substituted characters.",
                floor = 85,
                args = listOf(candidate, token, canonical)
            )
        }

        // (d) typosquat by edit distance, as before.
        var best: String? = null
        var bestDistance = Int.MAX_VALUE
        for (token in Brands.BRAND_DOMAINS.keys) {
            if (token.length < Brands.MIN_LENGTH_FOR_SUBSTRING_MATCH) continue
            if (primaryName == token) continue
            if (kotlin.math.abs(primaryName.length - token.length) > 2) continue
            val distance = getLevenshteinDistance(primaryName, token)
            if (distance in 1..2 && distance < bestDistance) {
                bestDistance = distance
                best = token
            }
        }
        if (best != null && Brands.canonicalFor(best) != registrable) {
            return Finding(
                R_TYPOSQUAT, 50,
                "• Typosquatting: Domain mimics verified brand '${Brands.canonicalFor(best)}' using typos.",
                args = listOf(Brands.canonicalFor(best).orEmpty())
            )
        }

        return null
    }

    private fun brandSpoofFinding(token: String): Finding = Finding(
        R_BRAND_SPOOF, 50,
        "• Brand Spoofing: Contains official trademark '$token' but is hosted on an " +
            "unofficial server.",
        args = listOf(token)
    )

    // ------------------------------------------------------------------
    // Preserved helpers
    // ------------------------------------------------------------------

    fun calculateShannonEntropy(str: String): Double {
        val len = str.length
        if (len == 0) return 0.0
        val freqs = HashMap<Char, Int>()
        for (c in str) freqs[c] = (freqs[c] ?: 0) + 1
        var entropy = 0.0
        for (count in freqs.values) {
            val p = count.toDouble() / len.toDouble()
            entropy -= (ln(p) / ln(2.0)) * p
        }
        return entropy
    }

    fun countOccurrences(str: String, sub: String): Int {
        if (sub.isEmpty()) return 0
        var count = 0
        var pos = str.indexOf(sub)
        while (pos != -1) {
            count++
            pos = str.indexOf(sub, pos + 1)
        }
        return count
    }

    /**
     * The label immediately left of the public suffix.
     *
     * Was a hardcoded `commonRegistryTlds` list plus a "last part is 2 characters" heuristic;
     * now delegates to the bundled Public Suffix List, falling back to the old behaviour when the
     * asset has not loaded yet.
     */
    fun extractPrimaryDomainName(hostname: String): String {
        if (hostname.isEmpty()) return ""
        val host = hostname.replace(Regex("^www\\."), "")
        if (PublicSuffixList.isInstalled()) {
            val primary = PublicSuffixList.current().primaryLabelOf(host)
            if (primary.isNotEmpty()) return primary
        }
        val parts = host.split(".")
        if (parts.size < 2) return host
        val lastPart = parts.last()
        val secondLastPart = parts[parts.size - 2]
        val commonRegistryTlds = listOf("co", "com", "org", "net", "gov", "edu", "asn", "id", "ac")
        val isMultiPartSuffix = lastPart.length == 2 && commonRegistryTlds.contains(secondLastPart)
        return if (isMultiPartSuffix && parts.size >= 3) parts[parts.size - 3] else parts[parts.size - 2]
    }

    fun getLevenshteinDistance(s1: String, s2: String): Int {
        val key = "$s1:$s2"
        levenshteinCache[key]?.let { return it }
        levenshteinCache["$s2:$s1"]?.let { return it }

        val dp = Array(s1.length + 1) { IntArray(s2.length + 1) }
        for (i in 0..s1.length) dp[i][0] = i
        for (j in 0..s2.length) dp[0][j] = j
        for (i in 1..s1.length) {
            for (j in 1..s2.length) {
                dp[i][j] = if (s1[i - 1] == s2[j - 1]) {
                    dp[i - 1][j - 1]
                } else {
                    min(dp[i - 1][j - 1] + 1, min(dp[i - 1][j] + 1, dp[i][j - 1] + 1))
                }
            }
        }
        val distance = dp[s1.length][s2.length]
        if (levenshteinCache.size < 4096) levenshteinCache[key] = distance
        return distance
    }

    // ------------------------------------------------------------------
    // Logistic model (standardised inputs) — constants unchanged
    // ------------------------------------------------------------------

    private val MEANS = mapOf(
        "url_length" to 57.9252, "valid_url" to 0.2801, "at_symbol" to 0.0084,
        "sensitive_words_count" to 0.2323, "path_length" to 16.2134, "isHttps" to 0.4277,
        "nb_dots" to 4.709, "nb_hyphens" to 0.5936, "nb_and" to 0.0153, "nb_or" to 0.1793,
        "nb_www" to 0.2295, "nb_com" to 0.6471, "nb_underscore" to 0.1403
    )

    private val STDS = mapOf(
        "url_length" to 20.1829, "valid_url" to 0.4491, "at_symbol" to 0.2446,
        "sensitive_words_count" to 0.4464, "path_length" to 18.8541, "isHttps" to 0.4947,
        "nb_dots" to 2.4244, "nb_hyphens" to 1.2514, "nb_and" to 0.1259, "nb_or" to 0.4291,
        "nb_www" to 0.4346, "nb_com" to 0.5373, "nb_underscore" to 0.5024
    )

    private val WEIGHTS = mapOf(
        "url_length" to 0.802, "valid_url" to 1.6832, "at_symbol" to -0.1313,
        "sensitive_words_count" to 0.2354, "path_length" to -0.6387, "isHttps" to 0.4263,
        "nb_dots" to -0.0477, "nb_hyphens" to 0.0966, "nb_and" to -0.0835, "nb_or" to -0.1758,
        "nb_www" to -0.6384, "nb_com" to 0.109, "nb_underscore" to -0.2232
    )

    private const val BIAS = 0.3105

    fun mlScore(features: Map<String, Double>): Double {
        var score = BIAS
        for ((key, value) in features) {
            val mean = MEANS[key] ?: 0.0
            val std = STDS[key] ?: 1.0
            val weight = WEIGHTS[key] ?: 0.0
            score += ((value - mean) / std) * weight
        }
        return score
    }

    fun mlProbability(features: Map<String, Double>): Double =
        1.0 / (1.0 + exp(-mlScore(features)))

    // ------------------------------------------------------------------

    private fun fallbackHost(trimmed: String): String =
        trimmed.removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore('?').substringAfterLast('@').lowercase()

    /** Test seam: the Levenshtein cache is process-wide and shared. */
    internal fun clearCaches() = levenshteinCache.clear()
}
