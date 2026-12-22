package com.phishguard

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

/**
 * The local log behind [HistoryActivity]. Device-only: nothing here is ever uploaded.
 */
class HistoryRepository private constructor(private val context: Context) {

    private val dao get() = AppDatabase.get(context).historyDao()

    suspend fun record(
        url: String,
        domain: String,
        level: RiskLevel,
        safetyScore: Int,
        warnings: List<String>,
        channel: LinkGateway.Channel,
        action: String,
        /** Defaulted, so every existing link-side caller is unchanged. */
        indicatorType: String = HistoryEntity.INDICATOR_LINK
    ) = withContext(Dispatchers.IO) {
        dao.insert(
            HistoryEntity(
                url = url,
                domain = domain,
                riskLevel = level.name,
                safetyScore = safetyScore,
                reasons = warnings.joinToString("\n"),
                channel = channel.name,
                action = action,
                checkedAt = System.currentTimeMillis(),
                indicatorType = indicatorType
            )
        )
        dao.trimTo(MAX_ROWS)
    }

    fun stream(): Flow<List<HistoryEntity>> = dao.stream()

    fun blockedCount(): Flow<Int> = dao.blockedCount()

    /**
     * Everything the home-screen dashboard needs, fetched in one hop off the main thread.
     *
     * [lastBlockedHost] is a bare host, never a full URL — the home screen is the most
     * over-the-shoulder-visible surface in the app, and the path of a phishing link often carries
     * the victim's own email address or a session token.
     */
    data class Stats(
        val totalChecked: Int = 0,
        val totalBlocked: Int = 0,
        val lastBlockedHost: String? = null
    )

    suspend fun stats(): Stats = withContext(Dispatchers.IO) {
        val lastBlock = dao.mostRecentBlock()
        Stats(
            totalChecked = dao.totalChecked(),
            totalBlocked = dao.totalBlocked(),
            lastBlockedHost = lastBlock?.let { row ->
                row.domain.takeIf { it.isNotBlank() }
                    ?: UrlNormalizer.hostOf(row.url).takeIf { it.isNotBlank() }
            }
        )
    }

    suspend fun clear() = withContext(Dispatchers.IO) { dao.clear() }

    companion object {
        private const val MAX_ROWS = 2000

        @Volatile
        private var instance: HistoryRepository? = null

        fun get(context: Context): HistoryRepository = instance ?: synchronized(this) {
            instance ?: HistoryRepository(context.applicationContext).also { instance = it }
        }
    }
}
