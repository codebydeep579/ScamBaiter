package com.phishguard

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

/**
 * What a UPI QR code actually does, in the largest type on the screen.
 *
 * The three facts a victim of the refund scam never sees before tapping: **who** is being paid
 * (the raw VPA, not a display name an attacker chose), **what name** the code claims, and **how
 * much is leaving the account**. Then [UpiGuard.MONEY_DIRECTION_WARNING], which is shown on every
 * amount-carrying code regardless of score, because the scam works on codes that are otherwise
 * technically clean.
 */
class UpiWarningActivity : AppCompatActivity() {

    private var raw: String = ""
    private var describedAsRefund: Boolean = false
    private var channel: LinkGateway.Channel = LinkGateway.Channel.QR_SCAN
    private var verdict: UpiGuard.UpiVerdict? = null
    private var confirmArmed = false

    private lateinit var btnPayAnyway: Button

    /**
     * Applies the chosen language before any resource on this screen is resolved. Runs on every
     * creation, and this screen is created fresh per scan, so the toggle takes effect immediately.
     */
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(Localization.wrap(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_upi_warning)

        raw = intent.getStringExtra(LinkGateway.EXTRA_UPI_RAW).orEmpty()
        describedAsRefund = intent.getBooleanExtra(LinkGateway.EXTRA_UPI_REFUND_CLAIM, false)
        channel = runCatching {
            LinkGateway.Channel.valueOf(
                intent.getStringExtra(LinkGateway.EXTRA_CHANNEL) ?: LinkGateway.Channel.QR_SCAN.name
            )
        }.getOrDefault(LinkGateway.Channel.QR_SCAN)

        val evaluated = UpiGuard.evaluate(
            raw = raw,
            describedAsRefund = describedAsRefund,
            vpaBlocklistLookup = BlocklistStore.get(this)::lookupVpa
        )
        if (evaluated == null) {
            Toast.makeText(this, R.string.upi_unreadable, Toast.LENGTH_LONG).show()
            finish()
            return
        }
        verdict = evaluated
        render(evaluated)
    }

    private fun render(v: UpiGuard.UpiVerdict) {
        val request = v.request
        val colour = getColor(v.riskLevel.colorRes)

        findViewById<TextView>(R.id.txtUpiHeadline).apply {
            setText(
                when (v.riskLevel) {
                    RiskLevel.DANGEROUS -> R.string.upi_headline_dangerous
                    RiskLevel.SUSPICIOUS -> R.string.upi_headline_suspicious
                    RiskLevel.SAFE -> R.string.upi_headline_check
                }
            )
            setTextColor(colour)
        }

        // --- the three facts, large ---
        findViewById<TextView>(R.id.txtUpiAmount).apply {
            val amount = request.amount
            if (amount != null && amount > 0) {
                text = UpiGuard.formatAmount(amount, request.currency)
                setTextColor(colour)
                visibility = View.VISIBLE
            } else {
                setText(R.string.upi_amount_open)
                visibility = View.VISIBLE
            }
        }
        findViewById<TextView>(R.id.txtUpiAmountLabel).setText(
            if (request.hasAmount) R.string.upi_amount_label else R.string.upi_amount_open_label
        )
        findViewById<TextView>(R.id.txtUpiVpa).text =
            request.payeeVpa.ifEmpty { getString(R.string.upi_no_vpa) }
        findViewById<TextView>(R.id.txtUpiPayeeName).text =
            request.payeeName.ifEmpty {
                request.merchantName.ifEmpty { getString(R.string.upi_no_name) }
            }

        findViewById<TextView>(R.id.txtUpiHandleStatus).apply {
            if (request.handle.isEmpty()) {
                visibility = View.GONE
            } else {
                visibility = View.VISIBLE
                text = if (v.handleRecognised) {
                    getString(R.string.upi_handle_known, request.handle)
                } else {
                    getString(R.string.upi_handle_unknown, request.handle)
                }
                setTextColor(
                    getColor(if (v.handleRecognised) R.color.risk_safe else R.color.risk_suspicious)
                )
            }
        }

        // --- the line that stops the most common fraud in India ---
        findViewById<TextView>(R.id.txtUpiMoneyDirection).apply {
            visibility = if (request.hasAmount) View.VISIBLE else View.GONE
            // Translated like any other finding. It is a fixed constant in UpiGuard rather than a
            // per-scan message, which is exactly why it is easy to leave behind in English — so it
            // carries reason code R_MONEY_DIRECTION and goes through the same lookup.
            text = ReasonText.render(
                this@UpiWarningActivity,
                PhishingEngine.Detail(UpiGuard.R_MONEY_DIRECTION)
            )?.removePrefix("\u2022 ") ?: UpiGuard.MONEY_DIRECTION_WARNING
        }

        // --- findings ---
        val reasonsView = findViewById<TextView>(R.id.txtUpiReasons)
        // The money-direction line has its own view above, so it is dropped from this list.
        val shown = v.details.filter { it.code != UpiGuard.R_MONEY_DIRECTION }
        val fallback = v.warnings.filter { it != UpiGuard.MONEY_DIRECTION_WARNING }
        val lines = ReasonText.renderAll(this, shown, fallback)
        if (lines.isEmpty()) {
            reasonsView.setText(R.string.upi_no_specific_findings)
        } else {
            reasonsView.text = lines.joinToString("\n\n")
        }

        findViewById<TextView>(R.id.txtUpiNote).apply {
            visibility = if (request.note.isEmpty()) View.GONE else View.VISIBLE
            text = getString(R.string.upi_note, request.note)
        }

        // --- actions ---
        findViewById<Button>(R.id.btnUpiCancel).setOnClickListener { finish() }

        btnPayAnyway = findViewById(R.id.btnUpiPayAnyway)
        btnPayAnyway.setBackgroundColor(colour)
        btnPayAnyway.setText(
            if (v.riskLevel.requiresExtraConfirmation) R.string.upi_pay_anyway_dangerous
            else R.string.upi_pay_anyway
        )
        btnPayAnyway.setOnClickListener { onPayAnyway(v) }

        findViewById<Button>(R.id.btnUpiReport).apply {
            visibility = if (Prefs.get(this@UpiWarningActivity).require().contributeReports) {
                View.VISIBLE
            } else {
                View.GONE
            }
            setOnClickListener {
                lifecycleScope.launch {
                    runCatching {
                        ReportQueue.get(this@UpiWarningActivity)
                            .enqueueUpi(v, channel, "REPORTED")
                        SyncScheduler.requestReportUpload(this@UpiWarningActivity)
                    }
                    isEnabled = false
                    setText(R.string.reported_thanks)
                }
            }
        }
    }

    private fun onPayAnyway(v: UpiGuard.UpiVerdict) {
        if (v.riskLevel.requiresExtraConfirmation && !confirmArmed) {
            confirmArmed = true
            btnPayAnyway.setText(R.string.upi_pay_anyway_confirm)
            btnPayAnyway.postDelayed({
                confirmArmed = false
                btnPayAnyway.setText(R.string.upi_pay_anyway_dangerous)
            }, CONFIRM_WINDOW_MS)
            return
        }

        // Hand the original intent to the real UPI apps. ScamBaiter registers no `upi://` filter,
        // so this cannot loop back into us.
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(v.request.raw))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val opened = runCatching {
            startActivity(Intent.createChooser(intent, getString(R.string.upi_choose_app)))
            true
        }.getOrDefault(false)

        if (!opened) Toast.makeText(this, R.string.upi_no_app, Toast.LENGTH_LONG).show()
        LinkGateway.get(this).afterVerdict(
            LinkGateway.Verdict.Upi(raw, v), channel, "IGNORED"
        )
        finish()
    }

    private companion object {
        const val CONFIRM_WINDOW_MS = 4000L
    }
}
