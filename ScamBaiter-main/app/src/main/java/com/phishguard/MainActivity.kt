package com.phishguard

import android.content.Intent
import android.os.Bundle
import android.text.format.DateUtils
import android.view.View
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.cardview.widget.CardView
import androidx.lifecycle.lifecycleScope
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.launch

/**
 * Home screen.
 *
 * Two changes from the shipped version:
 *  - the `VIEW`/`BROWSABLE` intent filters have moved to [LinkInterceptorActivity]; this activity
 *    now declares only `MAIN`/`LAUNCHER` and no longer handles incoming URLs itself;
 *  - `openInChrome` is gone. Browser selection lives in [BrowserResolver] and does not assume
 *    `com.android.chrome` exists.
 *
 * ML Kit is still loaded lazily and only inside the scanner path — never on the interception
 * path, which is why [LinkInterceptorActivity] does not extend or touch this class.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var roleBanner: View
    private lateinit var shieldStatus: TextView
    private lateinit var statChecked: TextView
    private lateinit var statBlocked: TextView
    private lateinit var lastBlock: TextView
    private lateinit var lastSync: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = Prefs.get(this)
        if (!prefs.require().onboardingComplete) {
            startActivity(Intent(this, OnboardingActivity::class.java))
            finish()
            return
        }

        setContentView(R.layout.activity_main)

        roleBanner = findViewById(R.id.bannerRoleMissing)
        shieldStatus = findViewById(R.id.txtShieldStatus)
        statChecked = findViewById(R.id.txtStatChecked)
        statBlocked = findViewById(R.id.txtStatBlocked)
        lastBlock = findViewById(R.id.txtLastBlock)
        lastSync = findViewById(R.id.txtLastSync)

        findViewById<CardView>(R.id.cardScanQr).setOnClickListener { startScan() }
        findViewById<Button>(R.id.btnSettings).setOnClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
        }
        findViewById<Button>(R.id.btnHistory).setOnClickListener {
            startActivity(Intent(this, HistoryActivity::class.java))
        }
        findViewById<Button>(R.id.btnFixRole).setOnClickListener {
            BrowserRole.request(this)
        }
    }

    override fun onResume() {
        super.onResume()
        // Not initialised means onCreate bounced to onboarding and never inflated a layout.
        if (!::roleBanner.isInitialized) return
        refreshRoleBanner()
        refreshDashboard()
    }

    /**
     * Without the browser role the app intercepts nothing, so this banner is persistent rather
     * than dismissible — a silent no-op security tool is worse than no security tool.
     */
    private fun refreshRoleBanner() {
        val held = BrowserRole.isHeld(this)
        roleBanner.visibility = if (held) View.GONE else View.VISIBLE
        shieldStatus.setText(if (held) R.string.shield_active else R.string.shield_inactive)
        shieldStatus.setTextColor(
            getColor(if (held) R.color.risk_safe else R.color.risk_suspicious)
        )
    }

    // ------------------------------------------------------------------
    // Protection dashboard
    // ------------------------------------------------------------------

    /**
     * Re-reads the counters on every resume, so coming back from a scan, from History or from
     * Settings shows current numbers rather than whatever was on screen when the activity was
     * first created.
     *
     * The Room reads happen on the IO dispatcher inside [HistoryRepository.stats]; only the render
     * runs here. `lifecycleScope` cancels the job if the user leaves before it lands, which is why
     * nothing here needs an isFinishing guard.
     */
    private fun refreshDashboard() {
        lifecycleScope.launch {
            val stats = HistoryRepository.get(this@MainActivity).stats()
            statChecked.text = stats.totalChecked.toString()
            statBlocked.text = stats.totalBlocked.toString()

            lastBlock.text = stats.lastBlockedHost
                ?.let { getString(R.string.last_block_recent, it) }
                ?: getString(R.string.last_block_none)

            lastSync.text = formatLastSync(Prefs.get(this@MainActivity).require().lastBlocklistSyncMillis)
        }
    }

    /**
     * `DateUtils` renders anything under a minute as "0 minutes ago", which reads like a bug, so
     * the sub-minute case gets its own string. A timestamp from the future (clock changed, restored
     * backup) is treated the same way rather than rendering "in 3 hours".
     */
    private fun formatLastSync(millis: Long): CharSequence {
        if (millis <= 0L) return getString(R.string.last_sync_never)
        val elapsed = System.currentTimeMillis() - millis
        if (elapsed < DateUtils.MINUTE_IN_MILLIS) return getString(R.string.last_sync_just_now)
        val relative = DateUtils.getRelativeTimeSpanString(
            millis,
            System.currentTimeMillis(),
            DateUtils.MINUTE_IN_MILLIS,
            DateUtils.FORMAT_ABBREV_RELATIVE
        )
        return getString(R.string.last_sync_at, relative)
    }

    // ------------------------------------------------------------------
    // QR scanning — the only place ML Kit is touched
    // ------------------------------------------------------------------

    private fun startScan() {
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()

        val scanner = GmsBarcodeScanning.getClient(this, options)
        scanner.startScan()
            .addOnSuccessListener { barcode -> onScanned(barcode.rawValue.orEmpty()) }
            .addOnFailureListener { e ->
                Toast.makeText(
                    this,
                    getString(R.string.scan_failed, e.message ?: ""),
                    Toast.LENGTH_LONG
                ).show()
            }
    }

    private fun onScanned(rawValue: String) {
        if (rawValue.isBlank()) {
            Toast.makeText(this, R.string.empty_qr, Toast.LENGTH_SHORT).show()
            return
        }

        // A UPI code that carries an amount is the fraud-shaped case. Before scoring it, ask the
        // one question that separates a normal payment from the refund scam — the engine cannot
        // infer this from the QR, only the user knows what they were told.
        val upi = UpiGuard.parse(rawValue)
        if (upi != null && upi.hasAmount) {
            askRefundFraming(rawValue)
            return
        }

        LinkGateway.get(this).route(this, rawValue, LinkGateway.Channel.QR_SCAN)
    }

    private fun askRefundFraming(rawValue: String) {
        AlertDialog.Builder(this)
            .setTitle(R.string.refund_check_title)
            .setMessage(R.string.refund_check_body)
            .setPositiveButton(R.string.refund_check_yes) { _, _ ->
                LinkGateway.get(this).route(
                    this, rawValue, LinkGateway.Channel.QR_SCAN, describedAsRefund = true
                )
            }
            .setNegativeButton(R.string.refund_check_no) { _, _ ->
                LinkGateway.get(this).route(this, rawValue, LinkGateway.Channel.QR_SCAN)
            }
            .setCancelable(true)
            .show()
    }

    /** Kept so a caller can push a link through the same path (used by Settings' test field). */
    fun checkManually(input: String) {
        lifecycleScope.launch {
            LinkGateway.get(this@MainActivity)
                .route(this@MainActivity, input, LinkGateway.Channel.MANUAL)
        }
    }
}
