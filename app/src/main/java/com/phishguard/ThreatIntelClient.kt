package com.phishguard

import android.util.Log
import com.google.gson.annotations.SerializedName
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Query
import java.util.concurrent.TimeUnit

// ----------------------------------------------------------------------
// Wire format
// ----------------------------------------------------------------------

data class ReportDto(
    @SerializedName("domain") val domain: String,
    @SerializedName("url_sha256") val urlSha256: String,
    /** Present only when the user opted in per-report via "Help others — report this link". */
    @SerializedName("url") val url: String? = null,
    @SerializedName("score") val score: Int,
    @SerializedName("reasons") val reasons: List<String>,
    @SerializedName("risk_level") val riskLevel: String,
    @SerializedName("detected_at") val detectedAt: String,
    @SerializedName("app_version") val appVersion: String,
    @SerializedName("install_id") val installId: String,
    @SerializedName("user_action") val userAction: String,
    @SerializedName("channel") val channel: String,
    @SerializedName("indicator_type") val indicatorType: String
)

data class ReportBatchDto(
    @SerializedName("reports") val reports: List<ReportDto>
)

data class BlocklistEntryDto(
    @SerializedName("value") val value: String?,
    @SerializedName("type") val type: String?,
    @SerializedName("verdict") val verdict: String?,
    @SerializedName("report_count") val reportCount: Int?,
    @SerializedName("first_seen") val firstSeen: String?
)

data class BlocklistResponseDto(
    @SerializedName("entries") val entries: List<BlocklistEntryDto>?,
    @SerializedName("next_cursor") val nextCursor: String?
)

interface ThreatIntelApi {

    @POST("v1/reports")
    suspend fun postReports(@Body body: ReportBatchDto): Response<Unit>

    @GET("v1/blocklist")
    suspend fun getBlocklist(@Query("since") since: String?): Response<BlocklistResponseDto>
}

// ----------------------------------------------------------------------

/**
 * Talks to the threat-intelligence backend.
 *
 * Everything here is optional to the app working. Every call is wrapped so a dead backend, a
 * captive portal or a device with no connectivity degrades to on-device-only scoring rather than
 * an error the user has to think about — that is the "works offline" constraint, enforced at the
 * one place that touches the network.
 *
 * The base URL is a build config field so the demo backend and a real deployment differ by one
 * Gradle property and no code.
 */
object ThreatIntelClient {

    private const val TAG = "ThreatIntel"
    private const val TIMEOUT_SECONDS = 15L

    private val api: ThreatIntelApi by lazy {
        val client = okhttp3.OkHttpClient.Builder()
            .connectTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            // No cookie jar is installed, so no cookies are stored or sent.
            .build()

        Retrofit.Builder()
            .baseUrl(BuildConfig.THREAT_INTEL_BASE_URL)
            .client(client)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ThreatIntelApi::class.java)
    }

    /** @return true when the batch was accepted and its rows can be deleted. */
    suspend fun uploadReports(reports: List<ReportDto>): Boolean {
        if (reports.isEmpty()) return true
        return try {
            val response = api.postReports(ReportBatchDto(reports))
            when {
                response.isSuccessful -> true
                // 4xx other than 429 means the server will never accept this batch; drop it
                // rather than retrying forever.
                response.code() in 400..499 && response.code() != 429 -> {
                    Log.w(TAG, "reports rejected permanently: ${response.code()}")
                    true
                }
                else -> {
                    Log.w(TAG, "report upload failed: ${response.code()}")
                    false
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "report upload error", e)
            false
        }
    }

    data class BlocklistPage(
        val entries: List<BlocklistEntity>,
        val nextCursor: String?,
        val succeeded: Boolean
    )

    suspend fun fetchBlocklist(since: String?): BlocklistPage {
        return try {
            val response = api.getBlocklist(since?.ifEmpty { null })
            if (!response.isSuccessful) {
                Log.w(TAG, "blocklist fetch failed: ${response.code()}")
                return BlocklistPage(emptyList(), since, false)
            }
            val body = response.body()
            val now = System.currentTimeMillis()
            val entries = body?.entries.orEmpty().mapNotNull { dto ->
                val type = dto.type?.uppercase() ?: BlocklistEntity.TYPE_DOMAIN
                // Phone entries take the E.164 normaliser rather than a lowercase; every other
                // type is an ASCII identifier where lowercasing is the right canonical form.
                val value = if (type == BlocklistEntity.TYPE_PHONE) {
                    PhoneNormalizer.normalize(dto.value).takeIf { PhoneNormalizer.isPlausible(it) }
                } else {
                    dto.value?.trim()?.lowercase()
                }
                if (value.isNullOrEmpty()) return@mapNotNull null
                BlocklistEntity(
                    value = value,
                    type = type,
                    verdict = dto.verdict ?: "REPORTED",
                    reportCount = dto.reportCount ?: 1,
                    firstSeen = dto.firstSeen.orEmpty(),
                    syncedAt = now
                )
            }
            BlocklistPage(entries, body?.nextCursor, true)
        } catch (e: Exception) {
            Log.w(TAG, "blocklist fetch error", e)
            BlocklistPage(emptyList(), since, false)
        }
    }
}
