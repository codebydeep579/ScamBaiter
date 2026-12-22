package com.phishguard

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.widget.Toast
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The one verdict path. Three entry points feed it and nothing else decides anything:
 *
 *   [LinkInterceptorActivity]  — links tapped anywhere on the phone (we are the default browser)
 *   [ShareReceiverActivity]    — Share -> ScamBaiter, for apps with embedded WebViews
 *   [ProcessTextActivity]      — "Check with ScamBaiter" in the text-selection menu
 *
 * ### The 200 ms rule
 * [inspect] is synchronous and touches nothing but memory: normalise, allow list, LRU cache,
 * in-memory blocklist index, then the pure-Kotlin engine. No disk beyond the warmed DataStore
 * snapshot, no network, no ML Kit, no layout inflation. Everything that *can* go slow — history
 * writes, report queueing, shortener resolution, RDAP — happens in [afterVerdict] or [enrich],
 * strictly after the link has already been handed off or the warning already shown.
 */
class LinkGateway private constructor(private val appContext: Context) {

    /** Where a link came from — recorded in history and sent as `channel` in reports. */
    enum class Channel {
        LINK_INTERCEPT, SHARE, PROCESS_TEXT, QR_SCAN, MANUAL,

        /** An incoming call screened by [ScamCallScreeningService]. */
        CALL_SCREEN
    }

    sealed interface Verdict {
        val input: String

        data class Safe(
            override val input: String,
            val result: PhishingEngine.Result,
            val fromAllowlist: Boolean = false
        ) : Verdict

        data class Risky(
            override val input: String,
            val result: PhishingEngine.Result
        ) : Verdict

        data class Upi(
            override val input: String,
            val upi: UpiGuard.UpiVerdict
        ) : Verdict

        data class Unsupported(
            override val input: String,
            val reason: String
        ) : Verdict
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // ------------------------------------------------------------------
    // Hot path
    // ------------------------------------------------------------------

    /**
     * On-device verdict. Safe to call on the main thread — that is the point.
     */
    @JvmOverloads
    fun inspect(rawInput: String, describedAsRefund: Boolean = false): Verdict {
        val raw = rawInput.trim()
        if (raw.isEmpty()) return Verdict.Unsupported(raw, "empty")

        if (UpiGuard.isUpiUri(raw)) {
            val upi = UpiGuard.evaluate(
                raw = raw,
                describedAsRefund = describedAsRefund,
                vpaBlocklistLookup = BlocklistStore.get(appContext)::lookupVpa
            ) ?: return Verdict.Unsupported(raw, "unparseable UPI intent")
            return Verdict.Upi(raw, upi)
        }

        val url = UrlNormalizer.normalize(raw)
        if (!UrlNormalizer.isWebScheme(url)) {
            return Verdict.Unsupported(raw, "unsupported scheme")
        }

        val cache = VerdictCache.get(appContext)
        val host = UrlNormalizer.hostOf(url)

        if (cache.isAllowed(host)) {
            val trusted = PhishingEngine.Result(
                url = url, domain = host, isSafe = true, score = 100,
                rating = RiskLevel.SAFE.name, warnings = emptyList()
            )
            return Verdict.Safe(raw, trusted, fromAllowlist = true)
        }

        val result = cache.get(url) ?: PhishingEngine.verifyUrl(url).also { cache.put(url, it) }
        return if (result.riskLevel == RiskLevel.SAFE) {
            Verdict.Safe(raw, result)
        } else {
            Verdict.Risky(raw, result)
        }
    }

    /**
     * Inspect and act: safe links go straight to the browser, everything else goes to a warning
     * screen. The caller finishes immediately afterwards.
     */
    @JvmOverloads
    fun route(
        activity: Activity,
        rawInput: String,
        channel: Channel,
        describedAsRefund: Boolean = false
    ) {
        when (val verdict = inspect(rawInput, describedAsRefund)) {
            is Verdict.Safe -> {
                val opened = BrowserResolver.openInBrowser(activity, verdict.result.url)
                if (!opened) {
                    Toast.makeText(activity, R.string.no_browser_found, Toast.LENGTH_LONG).show()
                }
                afterVerdict(verdict, channel, if (opened) "OPENED" else "NO_BROWSER")
            }

            is Verdict.Risky -> {
                activity.startActivity(warningIntent(activity, verdict.result, channel))
                afterVerdict(verdict, channel, "BLOCKED")
            }

            is Verdict.Upi -> {
                activity.startActivity(upiIntent(activity, verdict.upi, channel, describedAsRefund))
                afterVerdict(verdict, channel, "BLOCKED")
            }

            is Verdict.Unsupported -> {
                Toast.makeText(
                    activity,
                    activity.getString(R.string.cannot_check_link, verdict.reason),
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    fun warningIntent(context: Context, result: PhishingEngine.Result, channel: Channel): Intent =
        Intent(context, WarningActivity::class.java).apply {
            putExtra(EXTRA_URL, result.url)
            putExtra(EXTRA_RATING, result.rating)
            putExtra(EXTRA_SCORE, result.score)
            putExtra(EXTRA_CHANNEL, channel.name)
            putStringArrayListExtra(EXTRA_WARNINGS, ArrayList(result.warnings))
            putStringArrayListExtra(EXTRA_REASONS, ArrayList(result.reasons))
            // Language-free form of the same findings, so WarningActivity can render them in the
            // user's chosen language instead of the English baked in at scoring time.
            putStringArrayListExtra(EXTRA_DETAILS, DetailCodec.encode(result.details))
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }

    @JvmOverloads
    fun upiIntent(
        context: Context,
        verdict: UpiGuard.UpiVerdict,
        channel: Channel,
        describedAsRefund: Boolean = false
    ): Intent = Intent(context, UpiWarningActivity::class.java).apply {
        putExtra(EXTRA_UPI_RAW, verdict.request.raw)
        putExtra(EXTRA_CHANNEL, channel.name)
        putExtra(EXTRA_UPI_REFUND_CLAIM, describedAsRefund)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
    }

    // ------------------------------------------------------------------
    // Off the hot path
    // ------------------------------------------------------------------

    /**
     * History, reporting and enrichment. Fire-and-forget, always after the user has been served.
     */
    fun afterVerdict(verdict: Verdict, channel: Channel, action: String) {
        scope.launch {
            runCatching { recordHistory(verdict, channel, action) }
            runCatching { maybeQueueReport(verdict, channel, action) }
            runCatching { maybeFetchDomainAge(verdict) }
        }
    }

    private suspend fun recordHistory(verdict: Verdict, channel: Channel, action: String) {
        val repo = HistoryRepository.get(appContext)
        when (verdict) {
            is Verdict.Safe -> repo.record(
                verdict.result.url, verdict.result.domain, RiskLevel.SAFE,
                verdict.result.score, verdict.result.warnings, channel, action
            )
            is Verdict.Risky -> repo.record(
                verdict.result.url, verdict.result.domain, verdict.result.riskLevel,
                verdict.result.score, verdict.result.warnings, channel, action
            )
            is Verdict.Upi -> repo.record(
                verdict.upi.request.raw, verdict.upi.request.payeeVpa, verdict.upi.riskLevel,
                100 - verdict.upi.riskScore, verdict.upi.warnings, channel, action
            )
            is Verdict.Unsupported -> Unit
        }
    }

    private suspend fun maybeQueueReport(verdict: Verdict, channel: Channel, action: String) {
        if (!Prefs.get(appContext).require().contributeReports) return
        val queue = ReportQueue.get(appContext)
        when (verdict) {
            is Verdict.Risky ->
                if (verdict.result.riskLevel == RiskLevel.DANGEROUS) {
                    queue.enqueue(verdict.result, channel, action, includeFullUrl = false)
                }
            is Verdict.Upi ->
                if (verdict.upi.riskLevel == RiskLevel.DANGEROUS) {
                    queue.enqueueUpi(verdict.upi, channel, action)
                }
            else -> Unit
        }
    }

    private suspend fun maybeFetchDomainAge(verdict: Verdict) {
        if (!Prefs.get(appContext).require().enhancedChecking) return
        val host = when (verdict) {
            is Verdict.Risky -> verdict.result.domain
            is Verdict.Safe -> verdict.result.domain
            else -> return
        }
        if (host.isEmpty()) return
        val registrable = PublicSuffixList.current().registrableDomain(host)
        if (registrable.isEmpty() || RdapClient.hasAnswerFor(registrable)) return
        withContext(Dispatchers.IO) { RdapClient.fetchAgeDaysBlocking(registrable) }
    }

    /**
     * Resolve a shortener and re-score the destination. Suspending and explicitly *not* part of
     * [inspect] — the caller shows a "resolving…" state while this runs and updates the screen
     * when it returns. On failure the original verdict stands, so offline still works.
     */
    suspend fun resolveShortenedLink(result: PhishingEngine.Result): PhishingEngine.Result {
        if (!result.reasons.contains(PhishingEngine.R_SHORTENED)) return result
        return withContext(Dispatchers.IO) {
            val (rescored, resolution) = LinkResolver.resolveAndRescoreBlocking(result)
            if (resolution.succeeded && resolution.changed) {
                VerdictCache.get(appContext).put(result.url, rescored)
            }
            rescored
        }
    }

    companion object {
        const val EXTRA_URL = "URL"
        const val EXTRA_RATING = "RATING"
        const val EXTRA_SCORE = "SCORE"
        const val EXTRA_WARNINGS = "WARNINGS"
        const val EXTRA_REASONS = "REASONS"
        const val EXTRA_DETAILS = "DETAILS"
        const val EXTRA_CHANNEL = "CHANNEL"
        const val EXTRA_UPI_RAW = "UPI_RAW"
        const val EXTRA_UPI_REFUND_CLAIM = "UPI_REFUND_CLAIM"

        @Volatile
        private var instance: LinkGateway? = null

        fun get(context: Context): LinkGateway = instance ?: synchronized(this) {
            instance ?: LinkGateway(context.applicationContext).also { instance = it }
        }
    }
}
