package com.phishguard

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Outbound reports, staged locally before [ReportUploadWorker] drains them.
 *
 * ### Privacy rules, enforced here rather than documented elsewhere
 *  - **Nothing is queued at all when "contribute reports" is off.** [enqueue] returns early; there
 *    is no other path to the queue, so the toggle is genuinely a full stop and not a UI hint.
 *  - The default payload carries the **domain and `url_sha256`**, never the full URL. `fullUrl` is
 *    populated only when the user presses "Help others — report this link" for that one link,
 *    which is the per-report opt-in.
 *  - The only identifier is [InstallId] — a random UUID hashed at install, resettable from
 *    Settings. No ANDROID_ID, no advertising ID, no hardware identifier.
 */
class ReportQueue private constructor(private val context: Context) {

    private val dao get() = AppDatabase.get(context).reportDao()

    suspend fun enqueue(
        result: PhishingEngine.Result,
        channel: LinkGateway.Channel,
        userAction: String,
        includeFullUrl: Boolean
    ) = withContext(Dispatchers.IO) {
        if (!Prefs.get(context).require().contributeReports) return@withContext

        dao.insert(
            ReportEntity(
                domain = result.domain,
                urlSha256 = InstallId.hashUrl(result.url),
                fullUrl = if (includeFullUrl) result.url else null,
                score = result.riskScore,
                reasons = result.reasons.joinToString(","),
                riskLevel = result.rating,
                detectedAt = isoNow(),
                userAction = userAction,
                channel = channel.name,
                entryType = BlocklistEntity.TYPE_DOMAIN,
                createdAt = System.currentTimeMillis()
            )
        )
        Unit
    }

    suspend fun enqueueUpi(
        verdict: UpiGuard.UpiVerdict,
        channel: LinkGateway.Channel,
        userAction: String
    ) = withContext(Dispatchers.IO) {
        if (!Prefs.get(context).require().contributeReports) return@withContext

        dao.insert(
            ReportEntity(
                // For UPI the "domain" slot carries the VPA, which is the reportable indicator.
                domain = verdict.request.payeeVpa,
                urlSha256 = InstallId.hashUrl(verdict.request.raw),
                fullUrl = null,
                score = verdict.riskScore,
                reasons = verdict.reasons.joinToString(","),
                riskLevel = verdict.riskLevel.name,
                detectedAt = isoNow(),
                userAction = userAction,
                channel = channel.name,
                entryType = BlocklistEntity.TYPE_UPI_VPA,
                createdAt = System.currentTimeMillis()
            )
        )
        Unit
    }

    suspend fun batch(limit: Int): List<ReportEntity> = withContext(Dispatchers.IO) {
        dao.dropExhausted(MAX_ATTEMPTS)
        dao.batch(limit)
    }

    suspend fun markSent(ids: List<Long>) = withContext(Dispatchers.IO) { dao.delete(ids) }

    suspend fun markFailed(ids: List<Long>) = withContext(Dispatchers.IO) { dao.markAttempted(ids) }

    suspend fun pending(): Int = withContext(Dispatchers.IO) { dao.count() }

    suspend fun clear() = withContext(Dispatchers.IO) { dao.clear() }

    companion object {
        const val MAX_ATTEMPTS = 8

        fun isoNow(): String = isoFormat().format(Date())

        private fun isoFormat() =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }

        @Volatile
        private var instance: ReportQueue? = null

        fun get(context: Context): ReportQueue = instance ?: synchronized(this) {
            instance ?: ReportQueue(context.applicationContext).also { instance = it }
        }
    }
}
