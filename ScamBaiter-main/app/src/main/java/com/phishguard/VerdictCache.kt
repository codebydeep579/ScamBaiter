package com.phishguard

import android.content.Context

/**
 * Two jobs, both about not asking the user the same question twice.
 *
 *  - An LRU of recent verdicts, so tapping five links to the same host does not re-score it five
 *    times. Entries expire so a domain that gets blocklisted later is not trusted forever.
 *  - The persistent per-domain allow list — "I trust this site" — which survives restarts and is
 *    editable from Settings.
 *
 * Both lookups are in-memory and synchronous; this sits on the hot path.
 */
class VerdictCache private constructor(private val prefs: Prefs) {

    data class Entry(val result: PhishingEngine.Result, val storedAt: Long)

    private val lru = object : LinkedHashMap<String, Entry>(MAX_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>?): Boolean =
            size > MAX_ENTRIES
    }

    @Synchronized
    fun get(url: String): PhishingEngine.Result? {
        val key = keyFor(url)
        val entry = lru[key] ?: return null
        if (now() - entry.storedAt > TTL_MS) {
            lru.remove(key)
            return null
        }
        return entry.result
    }

    @Synchronized
    fun put(url: String, result: PhishingEngine.Result) {
        lru[keyFor(url)] = Entry(result, now())
    }

    @Synchronized
    fun invalidate(url: String) {
        lru.remove(keyFor(url))
    }

    @Synchronized
    fun clearMemory() = lru.clear()

    // ---- persistent allow list ----

    /**
     * True when the user has explicitly trusted this site. Compared on the **registrable domain**,
     * so trusting `example.com` covers `www.example.com` but never `example.com.evil.ru`.
     */
    fun isAllowed(host: String): Boolean {
        if (host.isEmpty()) return false
        val allowed = prefs.require().allowedDomains
        if (allowed.isEmpty()) return false
        val registrable = PublicSuffixList.current().registrableDomain(host)
        return allowed.contains(registrable) || allowed.contains(host.lowercase())
    }

    fun allowedDomains(): List<String> = prefs.require().allowedDomains.sorted()

    suspend fun allow(host: String) {
        val registrable = PublicSuffixList.current().registrableDomain(host).ifEmpty { host }
        prefs.allowDomain(registrable)
        clearMemory()
    }

    suspend fun revoke(domain: String) {
        prefs.revokeDomain(domain)
        clearMemory()
    }

    suspend fun clearAllowlist() {
        prefs.clearAllowlist()
        clearMemory()
    }

    private fun keyFor(url: String) = UrlNormalizer.normalize(url).lowercase()

    private fun now() = System.currentTimeMillis()

    companion object {
        private const val MAX_ENTRIES = 256
        private const val TTL_MS = 30L * 60 * 1000

        @Volatile
        private var instance: VerdictCache? = null

        fun get(context: Context): VerdictCache = instance ?: synchronized(this) {
            instance ?: VerdictCache(Prefs.get(context)).also { instance = it }
        }
    }
}
