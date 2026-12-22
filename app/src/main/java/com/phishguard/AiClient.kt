package com.phishguard

import android.util.Log
import com.google.gson.annotations.SerializedName
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.POST
import java.util.concurrent.TimeUnit

// ----------------------------------------------------------------------
// Wire format — mirrors AnalyseRequest / AnalyseResponse in backend/main.py.
// ----------------------------------------------------------------------

data class AnalyseRequestDto(
    @SerializedName("install_id") val installId: String,
    /** URL | MESSAGE | UPI — tells the model what it is looking at. */
    @SerializedName("kind") val kind: String,
    @SerializedName("content") val content: String,
    @SerializedName("domain") val domain: String,
    @SerializedName("risk_level") val riskLevel: String,
    /** The rule engine's own findings, so the model explains *these* rather than guessing. */
    @SerializedName("reasons") val reasons: List<String>
)

data class AnalyseResponseDto(
    @SerializedName("available") val available: Boolean?,
    @SerializedName("is_scam") val isScam: Boolean?,
    @SerializedName("confidence") val confidence: String?,
    @SerializedName("tactic") val tactic: String?,
    @SerializedName("explanation_en") val explanationEn: String?,
    @SerializedName("explanation_hi") val explanationHi: String?,
    @SerializedName("advice_en") val adviceEn: String?,
    @SerializedName("error") val error: String?
)

interface AiApi {
    @POST("v1/analyse")
    suspend fun analyse(@Body body: AnalyseRequestDto): Response<AnalyseResponseDto>
}

// ----------------------------------------------------------------------

/**
 * Optional AI second opinion on one already-flagged item.
 *
 * ### Why this is not on the hot path
 * Nothing here runs while a link is being scored. [PhishingEngine] has already decided and the
 * warning screen is already on screen by the time a user could tap "Explain this in detail". A
 * network round-trip to Gemini takes seconds; the safe-link budget is 200 ms. These are different
 * worlds and the code keeps them apart.
 *
 * ### Why there is no API key in this file
 * A key compiled into an APK can be extracted from it. The device talks to our own backend, which
 * holds the Gemini key server-side and rate-limits per install ID so one phone cannot drain the
 * shared free-tier quota.
 *
 * ### Why every failure is a [Verdict.Unavailable] and never an exception
 * The AI is a bonus on top of a verdict the user already has. A dead backend, no network or a
 * quota error must leave the warning screen exactly as useful as it was offline — so the whole
 * surface returns a sealed result and never throws.
 */
object AiClient {

    private const val TAG = "AiClient"

    /** Longer than the sync client's: a model generating text is slower than a JSON lookup. */
    private const val TIMEOUT_SECONDS = 30L

    sealed interface Verdict {
        /** The model answered. */
        data class Explained(
            val isScam: Boolean,
            val confidence: String,
            val tactic: String,
            val explanationEn: String,
            val explanationHi: String,
            val adviceEn: String
        ) : Verdict

        /** Anything else: off, offline, unconfigured, rate-limited, malformed. */
        data class Unavailable(val reason: String?) : Verdict
    }

    private val api: AiApi by lazy {
        val client = okhttp3.OkHttpClient.Builder()
            .connectTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            // One shot. A retry on a slow model call just makes the user wait twice.
            .retryOnConnectionFailure(false)
            .build()

        Retrofit.Builder()
            .baseUrl(BuildConfig.THREAT_INTEL_BASE_URL)
            .client(client)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(AiApi::class.java)
    }

    /**
     * Ask the backend to explain one flagged item.
     *
     * @param content the URL or message text the user is being warned about
     * @param domain  the registrable domain the engine extracted, if any
     * @param riskLevel the engine's own verdict, so the model explains rather than re-decides
     * @param reasons the engine's finding codes
     */
    suspend fun explain(
        installId: String,
        kind: String,
        content: String,
        domain: String,
        riskLevel: String,
        reasons: List<String>
    ): Verdict {
        if (content.isBlank()) return Verdict.Unavailable(null)

        return try {
            val response = api.analyse(
                AnalyseRequestDto(
                    installId = installId,
                    kind = kind,
                    content = content,
                    domain = domain,
                    riskLevel = riskLevel,
                    reasons = reasons
                )
            )

            if (!response.isSuccessful) {
                Log.w(TAG, "analyse failed: ${response.code()}")
                return Verdict.Unavailable(null)
            }

            val body = response.body() ?: return Verdict.Unavailable(null)

            // available=false is the backend's normal way of saying "no key", "rate limited" or
            // "the model returned something I could not parse". It carries a human-readable
            // reason, which is worth showing; an HTTP failure does not, so that stays generic.
            if (body.available != true) return Verdict.Unavailable(body.error)

            val en = body.explanationEn.orEmpty().trim()
            if (en.isEmpty()) return Verdict.Unavailable(null)

            Verdict.Explained(
                isScam = body.isScam ?: true,
                confidence = body.confidence.orEmpty(),
                tactic = body.tactic.orEmpty().trim(),
                explanationEn = en,
                explanationHi = body.explanationHi.orEmpty().trim(),
                adviceEn = body.adviceEn.orEmpty().trim()
            )
        } catch (e: Exception) {
            Log.w(TAG, "analyse error", e)
            Verdict.Unavailable(null)
        }
    }
}
