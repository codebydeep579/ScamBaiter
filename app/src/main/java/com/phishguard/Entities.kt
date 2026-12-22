package com.phishguard

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * One blocklist entry pushed down by `GET /v1/blocklist`.
 *
 * `value` is either a domain or a UPI VPA; `type` says which. Indexed because the lookup happens
 * on the hot path (through [BlocklistStore]'s in-memory index, with this as the durable backing).
 */
@Entity(
    tableName = "blocklist",
    indices = [Index(value = ["value"], unique = true), Index(value = ["type"])]
)
data class BlocklistEntity(
    @PrimaryKey val value: String,
    val type: String,
    val verdict: String,
    val reportCount: Int,
    val firstSeen: String,
    val syncedAt: Long
) {
    companion object {
        const val TYPE_DOMAIN = "DOMAIN"
        const val TYPE_UPI_VPA = "UPI_VPA"

        /**
         * A reported phone number. `value` holds the [PhoneNormalizer] canonical form, not the raw
         * string the reporter typed — same column, same table, different normalisation rule.
         */
        const val TYPE_PHONE = "PHONE"
    }
}

/**
 * Local log of every link this device checked. Never leaves the device — it is not the report
 * queue, it is the user's own record, and [HistoryActivity] is the only reader.
 */
@Entity(tableName = "history", indices = [Index(value = ["checkedAt"])])
data class HistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val url: String,
    val domain: String,
    val riskLevel: String,
    val safetyScore: Int,
    /** Human-readable warnings, newline-separated. */
    val reasons: String,
    val channel: String,
    val action: String,
    val checkedAt: Long,
    /**
     * What kind of thing was checked. A screened call is the same sort of event as a blocked link —
     * a verdict against an indicator — so it lives in this table rather than a parallel one, and
     * the home-screen counters pick it up for free.
     *
     * Defaulted so rows written before this column existed read back as links.
     */
    val indicatorType: String = INDICATOR_LINK
) {
    companion object {
        const val INDICATOR_LINK = "LINK"
        const val INDICATOR_CALL = "CALL"
    }
}

/**
 * A pending outbound report. Rows live here until [ReportUploadWorker] drains them, which is what
 * makes reporting batched, retryable and completely non-blocking for the UI.
 *
 * `fullUrl` is null unless the user pressed "Help others — report this link" for that specific
 * link. The default payload is domain + `url_sha256` only.
 */
@Entity(tableName = "report_queue", indices = [Index(value = ["createdAt"])])
data class ReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val urlSha256: String,
    val fullUrl: String?,
    val score: Int,
    val reasons: String,
    val riskLevel: String,
    val detectedAt: String,
    val userAction: String,
    val channel: String,
    val entryType: String,
    val attempts: Int = 0,
    val createdAt: Long
)
