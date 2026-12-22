package com.phishguard

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Community blocklist: Room for durability, an in-memory index for speed.
 *
 * The lookup has to run inside the 200 ms budget on every intercepted link, so it can never be a
 * database query. Instead the whole list is loaded into two hash maps at app start and after each
 * sync. Blocklists of this kind are tens of thousands of rows at most — a few MB of heap for an
 * O(1) answer on the hot path.
 *
 * Domain lookups are matched on the **registrable domain** as well as the exact host, so an entry
 * for `secure-sbi-verify.top` also catches `login.secure-sbi-verify.top` without catching
 * `secure-sbi-verify.top.example.com`.
 */
class BlocklistStore private constructor(private val context: Context) {

    @Volatile
    private var domains: Map<String, PhishingEngine.BlocklistHit> = emptyMap()

    @Volatile
    private var vpas: Map<String, PhishingEngine.BlocklistHit> = emptyMap()

    @Volatile
    private var phones: Map<String, PhishingEngine.BlocklistHit> = emptyMap()

    @Volatile
    var loaded: Boolean = false
        private set

    val size: Int get() = domains.size + vpas.size + phones.size

    /** Phone entries only. Shown in Settings so the demo seeding path is verifiable at a glance. */
    val phoneCount: Int get() = phones.size

    /** Non-blocking. Wired into [PhishingEngine.blocklistLookup]. */
    fun lookup(host: String, registrableDomain: String): PhishingEngine.BlocklistHit? {
        if (domains.isEmpty()) return null
        domains[host.lowercase()]?.let { return it }
        if (registrableDomain.isNotEmpty()) {
            domains[registrableDomain.lowercase()]?.let { return it }
        }
        return null
    }

    /** Non-blocking. Used by [UpiGuard] through [LinkGateway]. */
    fun lookupVpa(vpa: String): PhishingEngine.BlocklistHit? {
        if (vpas.isEmpty()) return null
        return vpas[vpa.lowercase()]
    }

    /**
     * Non-blocking. Used by [ScamCallScreeningService], which has a hard time budget from the OS
     * and therefore cannot afford a database query.
     *
     * [number] must already be in [PhoneNormalizer] canonical form — the same form used when the
     * entry was stored. Normalising on only one side of this lookup is the silent-failure mode the
     * normaliser's doc comment warns about.
     */
    fun lookupPhone(number: String): PhishingEngine.BlocklistHit? {
        if (phones.isEmpty() || number.isEmpty()) return null
        return phones[number]
    }

    /** Load the persisted list into memory. Call on a background thread at app start. */
    suspend fun warm() = withContext(Dispatchers.IO) {
        runCatching {
            val rows = AppDatabase.get(context).blocklistDao().all()
            index(rows)
            loaded = true
            Log.i(TAG, "blocklist warmed: ${rows.size} entries")
        }.onFailure { Log.w(TAG, "blocklist warm failed", it) }
        Unit
    }

    /** Persist a synced batch and re-index. */
    suspend fun merge(entries: List<BlocklistEntity>) = withContext(Dispatchers.IO) {
        if (entries.isEmpty()) return@withContext
        val dao = AppDatabase.get(context).blocklistDao()
        dao.upsertAll(entries)
        index(dao.all())
        loaded = true
    }

    suspend fun clear() = withContext(Dispatchers.IO) {
        AppDatabase.get(context).blocklistDao().clear()
        domains = emptyMap()
        vpas = emptyMap()
        phones = emptyMap()
    }

    private fun index(rows: List<BlocklistEntity>) {
        val domainMap = HashMap<String, PhishingEngine.BlocklistHit>(rows.size)
        val vpaMap = HashMap<String, PhishingEngine.BlocklistHit>(64)
        val phoneMap = HashMap<String, PhishingEngine.BlocklistHit>(64)
        for (row in rows) {
            val hit = PhishingEngine.BlocklistHit(row.value, row.verdict, row.reportCount)
            when (row.type) {
                BlocklistEntity.TYPE_UPI_VPA -> vpaMap[row.value.lowercase()] = hit
                // Re-normalised on the way in as well as on the way out. Rows can reach the table
                // from the sync worker or the debug seeder, and this is the one place that
                // guarantees both end up under the same key.
                BlocklistEntity.TYPE_PHONE -> phoneMap[PhoneNormalizer.normalize(row.value)] = hit
                else -> domainMap[row.value.lowercase()] = hit
            }
        }
        domains = domainMap
        vpas = vpaMap
        phones = phoneMap
    }

    companion object {
        private const val TAG = "BlocklistStore"

        @Volatile
        private var instance: BlocklistStore? = null

        fun get(context: Context): BlocklistStore = instance ?: synchronized(this) {
            instance ?: BlocklistStore(context.applicationContext).also { instance = it }
        }
    }
}
