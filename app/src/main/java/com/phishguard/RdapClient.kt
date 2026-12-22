package com.phishguard

import java.net.HttpURLConnection
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Domain age via public RDAP. **Opt-in, off by default** (`Prefs.enhancedChecking`).
 *
 * A domain registered in the last month is one of the strongest single phishing signals there is,
 * but asking for it sends the domain name off-device, so it sits behind the settings toggle
 * labelled "enhanced checking (sends links for verification)" and nothing here is ever called
 * unless that toggle is on.
 *
 * Two-part design so it can never block the verdict:
 *  - [cachedAgeDays] is a pure memory read, wired into [PhishingEngine.domainAgeDaysProvider];
 *  - [fetchAgeDaysBlocking] does the network call and must run on a background dispatcher, after
 *    a verdict has already been shown. A second, better verdict replaces the first if the answer
 *    changes anything.
 *
 * Only the registrable domain is ever sent — never the path, query or full URL.
 */
object RdapClient {

    private const val ENDPOINT = "https://rdap.org/domain/"
    private const val TIMEOUT_MS = 4000
    private const val MAX_CACHE = 512
    private const val NEGATIVE_TTL_MS = 6L * 60 * 60 * 1000

    private data class Entry(val ageDays: Int?, val fetchedAt: Long)

    private val cache = object : LinkedHashMap<String, Entry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>?): Boolean =
            size > MAX_CACHE
    }

    /** Non-blocking cache read. Safe on the hot path — this is what the engine calls. */
    @Synchronized
    fun cachedAgeDays(registrableDomain: String): Int? {
        val entry = cache[registrableDomain.lowercase()] ?: return null
        if (entry.ageDays == null && nowMs() - entry.fetchedAt > NEGATIVE_TTL_MS) return null
        return entry.ageDays
    }

    @Synchronized
    fun hasAnswerFor(registrableDomain: String): Boolean =
        cache.containsKey(registrableDomain.lowercase())

    @Synchronized
    private fun put(domain: String, ageDays: Int?) {
        cache[domain.lowercase()] = Entry(ageDays, nowMs())
    }

    @Synchronized
    fun clearCache() = cache.clear()

    /**
     * Fetch and cache the age of [registrableDomain] in days. Returns null when RDAP has no
     * answer, the network is unavailable, or the response has no registration event — all of
     * which degrade to on-device-only scoring rather than an error.
     *
     * **Blocking.** Never call from the main thread or the interception path.
     */
    fun fetchAgeDaysBlocking(registrableDomain: String): Int? {
        val domain = registrableDomain.trim().lowercase()
        if (domain.isEmpty() || !domain.contains('.')) return null
        cachedAgeDays(domain)?.let { return it }

        val body = try {
            val connection = (URI(ENDPOINT + domain).toURL()
                .openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                setRequestProperty("Accept", "application/rdap+json")
                setRequestProperty("User-Agent", "ScamBaiter-DomainAge/1.1")
            }
            val code = connection.responseCode
            if (code != 200) {
                connection.disconnect()
                put(domain, null)
                return null
            }
            connection.inputStream.bufferedReader().use { it.readText() }
        } catch (_: Exception) {
            put(domain, null)
            return null
        }

        val registered = parseRegistrationDate(body)
        if (registered == null) {
            put(domain, null)
            return null
        }
        val ageDays = ((nowMs() - registered) / 86_400_000L).toInt().coerceAtLeast(0)
        put(domain, ageDays)
        return ageDays
    }

    /**
     * Pull the `registration` event date out of an RDAP document.
     *
     * Deliberately a regex rather than a JSON parse: the only field we want is one string, the
     * documents are large, and this keeps the class free of `org.json` so it runs under plain
     * JVM unit tests.
     */
    fun parseRegistrationDate(json: String): Long? {
        val compact = json.replace(Regex("\\s+"), "")
        val match = Regex(
            "\"eventAction\":\"(?:registration)\",\"eventDate\":\"([^\"]+)\"" +
                "|\"eventDate\":\"([^\"]+)\",\"eventAction\":\"(?:registration)\""
        ).find(compact) ?: return null
        val raw = match.groupValues[1].ifEmpty { match.groupValues[2] }
        return parseIso8601(raw)
    }

    fun parseIso8601(value: String): Long? {
        val patterns = listOf(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            "yyyy-MM-dd'T'HH:mm:ssXXX",
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
            "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
            "yyyy-MM-dd'T'HH:mm:ss",
            "yyyy-MM-dd"
        )
        for (pattern in patterns) {
            try {
                val format = SimpleDateFormat(pattern, Locale.US)
                format.timeZone = TimeZone.getTimeZone("UTC")
                format.isLenient = false
                return format.parse(value)?.time
            } catch (_: Exception) {
                // try the next shape
            }
        }
        return null
    }

    /** Test seam. */
    @Volatile
    @JvmField
    var clock: () -> Long = { Date().time }

    private fun nowMs(): Long = clock()
}
