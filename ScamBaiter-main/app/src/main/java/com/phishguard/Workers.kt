package com.phishguard

import android.content.Context
import android.util.Log
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Drains the report queue. Batched, backed off, and never on a UI thread.
 *
 * Reports are only ever *created* when "contribute reports" is on ([ReportQueue.enqueue] checks),
 * and this worker checks again before sending, so turning the toggle off mid-flight stops
 * anything already queued from leaving.
 */
class ReportUploadWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val prefs = Prefs.get(applicationContext)
        prefs.warm()

        if (!prefs.snapshot.contributeReports) {
            // The toggle is off: drop whatever is staged rather than holding it.
            ReportQueue.get(applicationContext).clear()
            return Result.success()
        }

        val installId = ensureInstallId(prefs)
        val queue = ReportQueue.get(applicationContext)
        val batch = queue.batch(BATCH_SIZE)
        if (batch.isEmpty()) return Result.success()

        val dtos = batch.map { row ->
            ReportDto(
                domain = row.domain,
                urlSha256 = row.urlSha256,
                url = row.fullUrl,
                score = row.score,
                reasons = row.reasons.split(',').filter { it.isNotBlank() },
                riskLevel = row.riskLevel,
                detectedAt = row.detectedAt,
                appVersion = BuildConfig.VERSION_NAME,
                installId = installId,
                userAction = row.userAction,
                channel = row.channel,
                indicatorType = row.entryType
            )
        }

        val ids = batch.map { it.id }
        return if (ThreatIntelClient.uploadReports(dtos)) {
            queue.markSent(ids)
            Log.i(TAG, "uploaded ${ids.size} reports")
            if (queue.pending() > 0) Result.success() else Result.success()
        } else {
            queue.markFailed(ids)
            Result.retry()
        }
    }

    private suspend fun ensureInstallId(prefs: Prefs): String {
        val existing = prefs.snapshot.installId
        if (existing.isNotEmpty()) return existing
        val generated = InstallId.generate()
        prefs.setInstallId(generated)
        return generated
    }

    companion object {
        private const val TAG = "ReportUpload"
        const val BATCH_SIZE = 50
        const val NAME = "scambaiter-report-upload"
    }
}

/**
 * Pulls the community blocklist down and re-indexes it. Runs on app start and every 6 hours.
 *
 * Cursor-paged so an established install only ever fetches the delta. A failure is a no-op: the
 * previously synced list stays in Room and keeps working offline.
 */
class BlocklistSyncWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val prefs = Prefs.get(applicationContext)
        prefs.warm()

        val store = BlocklistStore.get(applicationContext)
        var cursor: String? = prefs.snapshot.blocklistCursor
        var pages = 0
        var total = 0

        while (pages < MAX_PAGES) {
            val page = ThreatIntelClient.fetchBlocklist(cursor)
            if (!page.succeeded) {
                // Offline or backend down — keep what we have and try again on the next tick.
                return if (total > 0) {
                    // Pages did land before the connection died, so the local list genuinely is
                    // fresher than it was. Stamping here keeps "last updated" honest; a run that
                    // merged nothing falls through to retry() and leaves the old stamp standing.
                    prefs.setLastBlocklistSync(System.currentTimeMillis())
                    Result.success()
                } else {
                    Result.retry()
                }
            }

            if (page.entries.isNotEmpty()) {
                store.merge(page.entries)
                total += page.entries.size
            }

            val next = page.nextCursor
            if (next.isNullOrEmpty() || next == cursor) break
            cursor = next
            prefs.setBlocklistCursor(next)
            pages++
            if (page.entries.isEmpty()) break
        }

        // A clean pass that merged nothing still counts: it means the backend confirmed there is
        // nothing new, which is exactly what "last updated: 5 minutes ago" should mean to a user.
        prefs.setLastBlocklistSync(System.currentTimeMillis())

        Log.i(TAG, "blocklist sync merged $total entries; store now ${store.size}")
        return Result.success()
    }

    companion object {
        private const val TAG = "BlocklistSync"
        const val MAX_PAGES = 20
        const val NAME_PERIODIC = "scambaiter-blocklist-sync"
        const val NAME_ONESHOT = "scambaiter-blocklist-sync-now"
    }
}

/**
 * One place that knows the schedule, so nothing else has to reason about WorkManager policies.
 */
object SyncScheduler {

    private val networkConstraint = Constraints.Builder()
        .setRequiredNetworkType(NetworkType.CONNECTED)
        .build()

    /** Called from [ScamBaiterApp]: sync now, then every 6 hours. */
    fun schedule(context: Context) {
        val work = WorkManager.getInstance(context)

        work.enqueueUniqueWork(
            BlocklistSyncWorker.NAME_ONESHOT,
            ExistingWorkPolicy.KEEP,
            OneTimeWorkRequestBuilder<BlocklistSyncWorker>()
                .setConstraints(networkConstraint)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
        )

        work.enqueueUniquePeriodicWork(
            BlocklistSyncWorker.NAME_PERIODIC,
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<BlocklistSyncWorker>(6, TimeUnit.HOURS)
                .setConstraints(networkConstraint)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 5, TimeUnit.MINUTES)
                .build()
        )
    }

    /** Nudge the uploader. Safe to call from a UI thread; WorkManager does the rest. */
    fun requestReportUpload(context: Context) {
        WorkManager.getInstance(context).enqueueUniqueWork(
            ReportUploadWorker.NAME,
            ExistingWorkPolicy.APPEND_OR_REPLACE,
            OneTimeWorkRequestBuilder<ReportUploadWorker>()
                .setConstraints(networkConstraint)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
        )
    }

    fun syncBlocklistNow(context: Context) {
        WorkManager.getInstance(context).enqueueUniqueWork(
            BlocklistSyncWorker.NAME_ONESHOT,
            ExistingWorkPolicy.REPLACE,
            OneTimeWorkRequestBuilder<BlocklistSyncWorker>()
                .setConstraints(networkConstraint)
                .build()
        )
    }
}
