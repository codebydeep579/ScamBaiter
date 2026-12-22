package com.phishguard

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

/**
 * The hold screen for anything that is not SAFE.
 *
 * Behaviour driven by [RiskLevel]:
 *  - colour of the headline, score chip and buttons;
 *  - DANGEROUS requires a second deliberate tap on "open anyway"
 *    ([RiskLevel.requiresExtraConfirmation]); SUSPICIOUS opens on one.
 *
 * Button ids from the original layout are preserved: `btnGoBack`, `btnIgnoreAndOpen`,
 * `btnOpenSandbox`.
 */
class WarningActivity : AppCompatActivity() {

    private var url: String = ""
    private var channel: LinkGateway.Channel = LinkGateway.Channel.LINK_INTERCEPT
    private var level: RiskLevel = RiskLevel.SUSPICIOUS
    private var reasons: List<String> = emptyList()
    private var warnings: List<String> = emptyList()
    private var details: List<PhishingEngine.Detail> = emptyList()
    private var safetyScore: Int = 0

    private var confirmArmed = false

    /** The URL the on-screen AI explanation describes. Empty when there is none. */
    private var explainedUrl: String = ""
    private var aiInFlight = false

    private lateinit var txtUrlBlocked: TextView
    private lateinit var txtWarningReasons: TextView
    private lateinit var txtHeadline: TextView
    private lateinit var txtScore: TextView
    private lateinit var txtAdvancedToggle: TextView
    private lateinit var btnIgnoreAndOpen: Button
    private lateinit var btnTrustSite: Button
    private lateinit var btnReport: Button
    private lateinit var resolvingRow: View
    private lateinit var resolvingSpinner: ProgressBar
    private lateinit var txtResolving: TextView

    private lateinit var btnExplainAi: Button
    private lateinit var rowAiLoading: View
    private lateinit var txtAiStatus: TextView
    private lateinit var cardAi: View
    private lateinit var txtAiTactic: TextView
    private lateinit var txtAiExplanation: TextView
    private lateinit var txtAiAdvice: TextView

    /**
     * Applies the chosen language before any resource on this screen is resolved.
     *
     * Android calls this on every creation of the activity, and a warning screen is created fresh
     * for every warning, so switching the toggle in Settings shows up on the very next link with no
     * restart. Nothing about the language is cached in a field.
     */
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(Localization.wrap(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_warning)

        url = intent.getStringExtra(LinkGateway.EXTRA_URL).orEmpty()
        safetyScore = intent.getIntExtra(LinkGateway.EXTRA_SCORE, 0)
        level = RiskLevel.fromRating(
            intent.getStringExtra(LinkGateway.EXTRA_RATING) ?: RiskLevel.SUSPICIOUS.name
        )
        warnings = intent.getStringArrayListExtra(LinkGateway.EXTRA_WARNINGS) ?: arrayListOf()
        reasons = intent.getStringArrayListExtra(LinkGateway.EXTRA_REASONS) ?: arrayListOf()
        details = DetailCodec.decode(intent.getStringArrayListExtra(LinkGateway.EXTRA_DETAILS))
        channel = runCatching {
            LinkGateway.Channel.valueOf(
                intent.getStringExtra(LinkGateway.EXTRA_CHANNEL)
                    ?: LinkGateway.Channel.LINK_INTERCEPT.name
            )
        }.getOrDefault(LinkGateway.Channel.LINK_INTERCEPT)

        bindViews()
        render()

        if (reasons.contains(PhishingEngine.R_SHORTENED)) resolveShortener()
    }

    private fun bindViews() {
        txtUrlBlocked = findViewById(R.id.txtUrlBlocked)
        txtWarningReasons = findViewById(R.id.txtWarningReasons)
        txtHeadline = findViewById(R.id.txtWarningHeadline)
        txtScore = findViewById(R.id.txtWarningScore)
        txtAdvancedToggle = findViewById(R.id.txtAdvancedToggle)
        btnIgnoreAndOpen = findViewById(R.id.btnIgnoreAndOpen)
        btnTrustSite = findViewById(R.id.btnTrustSite)
        btnReport = findViewById(R.id.btnReportLink)
        resolvingRow = findViewById(R.id.rowResolving)
        resolvingSpinner = findViewById(R.id.progressResolving)
        txtResolving = findViewById(R.id.txtResolving)

        findViewById<Button>(R.id.btnGoBack).setOnClickListener { finish() }

        findViewById<Button>(R.id.btnOpenSandbox).setOnClickListener {
            startActivity(
                Intent(this, SandboxActivity::class.java)
                    .putExtra(LinkGateway.EXTRA_URL, url)
            )
        }

        txtAdvancedToggle.setOnClickListener {
            val showing = btnIgnoreAndOpen.visibility == View.VISIBLE
            btnIgnoreAndOpen.visibility = if (showing) View.GONE else View.VISIBLE
            btnTrustSite.visibility = if (showing) View.GONE else View.VISIBLE
            txtAdvancedToggle.setText(
                if (showing) R.string.advanced_options_closed else R.string.advanced_options_open
            )
            if (showing) disarmConfirm()
        }

        btnIgnoreAndOpen.setOnClickListener { onOpenAnyway() }

        btnTrustSite.setOnClickListener {
            val host = UrlNormalizer.hostOf(url)
            lifecycleScope.launch {
                VerdictCache.get(this@WarningActivity).allow(host)
                Toast.makeText(
                    this@WarningActivity,
                    getString(R.string.now_trusting, host),
                    Toast.LENGTH_SHORT
                ).show()
                openAndFinish("TRUSTED")
            }
        }

        btnReport.setOnClickListener { reportThisLink() }

        btnExplainAi = findViewById(R.id.btnExplainAi)
        rowAiLoading = findViewById(R.id.rowAiLoading)
        txtAiStatus = findViewById(R.id.txtAiStatus)
        cardAi = findViewById(R.id.cardAi)
        txtAiTactic = findViewById(R.id.txtAiTactic)
        txtAiExplanation = findViewById(R.id.txtAiExplanation)
        txtAiAdvice = findViewById(R.id.txtAiAdvice)

        btnExplainAi.setOnClickListener { explainWithAi() }
    }

    private fun render() {
        txtUrlBlocked.text = url
        txtHeadline.setText(level.headlineRes)
        txtHeadline.setTextColor(getColor(level.colorRes))
        txtScore.text = getString(R.string.risk_score_of, 100 - safetyScore)
        txtScore.setTextColor(getColor(level.colorRes))

        // Rendered from `details` (code + args) rather than `warnings` (English, fixed at scoring
        // time). ReasonText falls back to the English line per-finding for any code it has no
        // template for, so a missing translation shows one English line rather than a blank.
        val lines = ReasonText.renderAll(this, details, warnings)
        txtWarningReasons.text = if (lines.isEmpty()) {
            getString(R.string.generic_reason, safetyScore)
        } else {
            lines.joinToString("\n\n")
        }

        btnIgnoreAndOpen.setText(
            if (level.requiresExtraConfirmation) R.string.open_anyway_dangerous
            else R.string.open_anyway
        )
        btnIgnoreAndOpen.setBackgroundColor(getColor(level.colorRes))

        val prefs = Prefs.get(this).require()
        btnReport.visibility = if (prefs.contributeReports) View.VISIBLE else View.GONE

        // The AI button only exists if the user opted in. If a shortener resolved to a different
        // destination after an explanation was already fetched, that explanation describes a URL
        // the user is no longer looking at — throw it away and offer the button again.
        val stale = explainedUrl.isNotEmpty() && explainedUrl != url
        if (stale) {
            explainedUrl = ""
            cardAi.visibility = View.GONE
            rowAiLoading.visibility = View.GONE
        }
        btnExplainAi.visibility = when {
            !prefs.aiAnalysisEnabled -> View.GONE
            explainedUrl == url -> View.GONE          // already answered for this URL
            aiInFlight -> View.GONE
            else -> View.VISIBLE
        }
    }

    /**
     * DANGEROUS links need two taps. The first arms the button and relabels it, the second opens.
     * Anything else opens on the first tap — a SUSPICIOUS verdict is a caution, not a wall.
     */
    private fun onOpenAnyway() {
        if (level.requiresExtraConfirmation && !confirmArmed) {
            confirmArmed = true
            btnIgnoreAndOpen.setText(R.string.open_anyway_confirm)
            btnIgnoreAndOpen.postDelayed({ disarmConfirm() }, CONFIRM_WINDOW_MS)
            return
        }
        openAndFinish("IGNORED")
    }

    private fun disarmConfirm() {
        if (!confirmArmed) return
        confirmArmed = false
        if (::btnIgnoreAndOpen.isInitialized) {
            btnIgnoreAndOpen.setText(
                if (level.requiresExtraConfirmation) R.string.open_anyway_dangerous
                else R.string.open_anyway
            )
        }
    }

    private fun openAndFinish(action: String) {
        val opened = BrowserResolver.openInBrowser(this, url)
        if (!opened) Toast.makeText(this, R.string.no_browser_found, Toast.LENGTH_LONG).show()
        LinkGateway.get(this).afterVerdict(
            LinkGateway.Verdict.Risky(url, currentResult()), channel, action
        )
        finish()
    }

    private fun currentResult() = PhishingEngine.Result(
        url = url,
        domain = UrlNormalizer.hostOf(url),
        isSafe = level == RiskLevel.SAFE,
        score = safetyScore,
        rating = level.name,
        warnings = warnings,
        reasons = reasons
    )

    // ------------------------------------------------------------------

    /**
     * Shortened links are scored on the shortener's own domain, which tells the user nothing.
     * Resolve in the background and re-render with the real destination. Never blocks the screen:
     * the verdict is already on display before this starts, and a failure leaves it untouched.
     */
    private fun resolveShortener() {
        resolvingRow.visibility = View.VISIBLE
        resolvingSpinner.visibility = View.VISIBLE
        txtResolving.setText(R.string.resolving_link)

        lifecycleScope.launch {
            val resolved = runCatching {
                LinkGateway.get(this@WarningActivity).resolveShortenedLink(currentResult())
            }.getOrNull()

            resolvingSpinner.visibility = View.GONE
            if (resolved == null || resolved.url == url) {
                txtResolving.setText(R.string.resolving_failed)
                return@launch
            }

            url = resolved.url
            safetyScore = resolved.score
            level = resolved.riskLevel
            warnings = resolved.warnings
            reasons = resolved.reasons
            details = resolved.details
            disarmConfirm()
            render()
            txtResolving.text = getString(R.string.resolved_to, resolved.domain)
        }
    }

    /**
     * Per-report opt-in for the full URL. Reporting the *domain* happens automatically when the
     * "contribute reports" toggle is on; the full URL only ever leaves the device when the user
     * presses this button, for this one link.
     */
    private fun reportThisLink() {
        lifecycleScope.launch {
            runCatching {
                ReportQueue.get(this@WarningActivity)
                    .enqueue(currentResult(), channel, "REPORTED", includeFullUrl = true)
                SyncScheduler.requestReportUpload(this@WarningActivity)
            }
            btnReport.isEnabled = false
            btnReport.setText(R.string.reported_thanks)
        }
    }

    // ------------------------------------------------------------------

    /**
     * Asks the backend for a plain-language explanation of *this* link.
     *
     * Explicitly user-initiated, and that is the whole design: the verdict on screen was reached
     * offline before this button existed, so nothing about the link has left the phone yet. One
     * tap is the moment the user consents to it leaving, for this one link.
     *
     * A failure is not an error dialog. The button goes away and a muted line says the
     * explanation is unavailable — the warning itself is untouched and still actionable.
     */
    private fun explainWithAi() {
        if (aiInFlight) return
        aiInFlight = true
        btnExplainAi.visibility = View.GONE
        cardAi.visibility = View.GONE
        rowAiLoading.visibility = View.VISIBLE
        txtAiStatus.setText(R.string.ai_thinking)

        // Captured before the suspend call so a shortener resolving mid-flight cannot make the
        // response render against a different URL than the one it was asked about.
        val askedAbout = url
        val installId = Prefs.get(this).require().installId

        lifecycleScope.launch {
            val verdict = AiClient.explain(
                installId = installId,
                kind = "URL",
                content = askedAbout,
                domain = UrlNormalizer.hostOf(askedAbout),
                riskLevel = level.name,
                reasons = reasons
            )

            aiInFlight = false
            if (askedAbout != url) {
                // The link changed underneath us; this answer is about something else now.
                rowAiLoading.visibility = View.GONE
                render()
                return@launch
            }

            when (verdict) {
                is AiClient.Verdict.Explained -> {
                    rowAiLoading.visibility = View.GONE
                    explainedUrl = askedAbout
                    showExplanation(verdict)
                }
                is AiClient.Verdict.Unavailable -> {
                    // Stays visible as a muted line rather than vanishing, so a user who tapped
                    // the button gets an answer to their tap.
                    findViewById<ProgressBar>(R.id.progressAi).visibility = View.GONE
                    txtAiStatus.text = verdict.reason?.takeIf { it.isNotBlank() }
                        ?: getString(R.string.ai_unavailable)
                }
            }
        }
    }

    private fun showExplanation(v: AiClient.Verdict.Explained) {
        // Hindi when the user chose Hindi and the model actually produced it; English otherwise.
        // A missing translation must never blank the card.
        val hindiChosen = Localization.current(this) == AppLanguage.HINDI
        val body = if (hindiChosen && v.explanationHi.isNotBlank()) v.explanationHi
        else v.explanationEn

        txtAiTactic.visibility = if (v.tactic.isBlank()) View.GONE else View.VISIBLE
        txtAiTactic.text = getString(R.string.ai_tactic, v.tactic)

        txtAiExplanation.text = body

        txtAiAdvice.visibility = if (v.adviceEn.isBlank()) View.GONE else View.VISIBLE
        txtAiAdvice.text = v.adviceEn

        cardAi.visibility = View.VISIBLE
    }

    private companion object {
        const val CONFIRM_WINDOW_MS = 4000L
    }
}
