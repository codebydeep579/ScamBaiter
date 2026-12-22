package com.phishguard

import android.os.Bundle
import android.view.View
import android.widget.EditText
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.RadioGroup
import android.widget.Spinner
import androidx.appcompat.widget.SwitchCompat
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Everything the user is allowed to change, including the two switches that decide whether this
 * app talks to a network at all.
 *
 * Both network toggles default to **off** and are labelled with what they actually do rather than
 * with a euphemism, because "enhanced checking" alone does not tell anyone that a domain name
 * leaves their phone.
 */
class SettingsActivity : AppCompatActivity() {

    private lateinit var browserSpinner: Spinner
    private lateinit var switchEnhanced: SwitchCompat
    private lateinit var switchContribute: SwitchCompat
    private lateinit var switchAiAnalysis: SwitchCompat
    private lateinit var txtInstallId: TextView
    private lateinit var allowlistContainer: LinearLayout
    private lateinit var txtAllowlistEmpty: TextView
    private lateinit var txtBlocklistStatus: TextView

    private var browsers: List<BrowserResolver.BrowserInfo> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_settings)

        browserSpinner = findViewById(R.id.spinnerBrowser)
        switchEnhanced = findViewById(R.id.switchEnhancedChecking)
        switchContribute = findViewById(R.id.switchContributeReports)
        switchAiAnalysis = findViewById(R.id.switchAiAnalysis)
        txtInstallId = findViewById(R.id.txtInstallId)
        allowlistContainer = findViewById(R.id.containerAllowlist)
        txtAllowlistEmpty = findViewById(R.id.txtAllowlistEmpty)
        txtBlocklistStatus = findViewById(R.id.txtBlocklistStatus)

        findViewById<Button>(R.id.btnSetDefaultBrowser).setOnClickListener {
            BrowserRole.request(this)
        }
        findViewById<Button>(R.id.btnResetInstallId).setOnClickListener { confirmResetInstallId() }
        findViewById<Button>(R.id.btnClearAllowlist).setOnClickListener { confirmClearAllowlist() }
        findViewById<Button>(R.id.btnSyncNow).setOnClickListener {
            SyncScheduler.syncBlocklistNow(this)
            Toast.makeText(this, R.string.sync_requested, Toast.LENGTH_SHORT).show()
        }

        setupBrowserPicker()
        setupLanguage()
        setupCallScreening()
        setupToggles()
    }

    override fun onResume() {
        super.onResume()
        renderCallRoleStatus()
        renderInstallId()
        renderAllowlist()
        renderBlocklistStatus()
        findViewById<TextView>(R.id.txtRoleStatus).apply {
            val held = BrowserRole.isHeld(this@SettingsActivity)
            setText(if (held) R.string.role_status_held else R.string.role_status_missing)
            setTextColor(getColor(if (held) R.color.risk_safe else R.color.risk_suspicious))
        }
    }

    // ------------------------------------------------------------------

    private fun setupBrowserPicker() {
        browsers = BrowserResolver.availableBrowsers(this)
        if (browsers.isEmpty()) {
            browserSpinner.visibility = View.GONE
            findViewById<TextView>(R.id.txtBrowserHint).setText(R.string.no_browsers_found)
            return
        }

        val adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_item,
            browsers.map { it.label }
        ).apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
        browserSpinner.adapter = adapter

        val chosenIndex = browsers.indexOfFirst { it.isDefault }.takeIf { it >= 0 } ?: 0
        browserSpinner.setSelection(chosenIndex, false)
        if (!BrowserResolver.hasChosenBrowser(this)) {
            findViewById<TextView>(R.id.txtBrowserHint).setText(R.string.pick_a_browser)
        }

        browserSpinner.onItemSelectedListener =
            object : android.widget.AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: android.widget.AdapterView<*>?,
                    view: View?,
                    position: Int,
                    id: Long
                ) {
                    val pick = browsers.getOrNull(position) ?: return
                    // Android fires this once during initial layout. Comparing against what is
                    // already stored makes the handler idempotent, which is more reliable than a
                    // "skip the first callback" flag — that flag swallows the user's real first
                    // pick on the paths where the initial callback never arrives.
                    if (pick.packageName == Prefs.get(this@SettingsActivity).require().browserPackage) {
                        return
                    }
                    lifecycleScope.launch {
                        BrowserResolver.chooseBrowser(this@SettingsActivity, pick.packageName)
                        findViewById<TextView>(R.id.txtBrowserHint).text =
                            getString(R.string.browser_selected, pick.label)
                    }
                }

                override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = Unit
            }
    }

    /**
     * Two radio buttons rather than a switch, because a switch implies "off = nothing" and there is
     * no off state here — one of the two languages is always in effect.
     *
     * Nothing is recreated when this changes. The warning screens read the preference in their
     * `attachBaseContext`, which Android runs each time one is created, so the next warning picks
     * the new language up on its own.
     */
    private fun setupLanguage() {
        val group = findViewById<RadioGroup>(R.id.groupLanguage)
        val current = AppLanguage.fromCode(Prefs.get(this).require().appLanguage)
        group.check(
            if (current == AppLanguage.HINDI) R.id.radioLanguageHindi else R.id.radioLanguageEnglish
        )

        group.setOnCheckedChangeListener { _, checkedId ->
            val picked =
                if (checkedId == R.id.radioLanguageHindi) AppLanguage.HINDI else AppLanguage.ENGLISH
            if (picked.code == Prefs.get(this).require().appLanguage) return@setOnCheckedChangeListener
            lifecycleScope.launch {
                Prefs.get(this@SettingsActivity).setAppLanguage(picked.code)
                // Confirm in the language just chosen, so the choice is self-evidently working.
                Toast.makeText(
                    this@SettingsActivity,
                    Localization.wrap(this@SettingsActivity, picked)
                        .getString(R.string.language_changed),
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }

    // ------------------------------------------------------------------
    // Scam call screening
    // ------------------------------------------------------------------

    /**
     * The whole card stays hidden below Android 10, where the call-screening role does not exist
     * (see [CallScreeningRole]). Showing a control that cannot work is worse than not offering the
     * feature at all.
     */
    private fun setupCallScreening() {
        val card = findViewById<View>(R.id.cardCallScreening)
        if (!CallScreeningRole.isSupported(this)) {
            card.visibility = View.GONE
            return
        }
        card.visibility = View.VISIBLE

        findViewById<Button>(R.id.btnEnableCallScreening).setOnClickListener {
            // Re-requestable on purpose: the role can be denied, or later taken by another app
            // (Truecaller, an OEM dialer), and the user needs a way back without reinstalling.
            if (!CallScreeningRole.request(this)) {
                Toast.makeText(this, R.string.call_role_unavailable, Toast.LENGTH_LONG).show()
            }
        }

        val autoBlock = findViewById<SwitchCompat>(R.id.switchAutoBlockCalls)
        autoBlock.isChecked = Prefs.get(this).require().autoBlockScamCalls
        autoBlock.setOnCheckedChangeListener { _, checked ->
            if (checked) {
                // Turning this on can cause a missed real call, so it is explained before it is
                // accepted — and the switch snaps back if the user declines.
                confirmAutoBlock(autoBlock)
            } else {
                lifecycleScope.launch {
                    Prefs.get(this@SettingsActivity).setAutoBlockScamCalls(false)
                }
            }
        }

        setupDebugSeed()
    }

    private fun confirmAutoBlock(switch: SwitchCompat) {
        AlertDialog.Builder(this)
            .setTitle(R.string.auto_block_calls)
            .setMessage(R.string.auto_block_calls_explain)
            .setPositiveButton(R.string.auto_block_calls_accept) { _, _ ->
                lifecycleScope.launch {
                    Prefs.get(this@SettingsActivity).setAutoBlockScamCalls(true)
                }
            }
            .setNegativeButton(android.R.string.cancel) { _, _ -> switch.isChecked = false }
            .setOnCancelListener { switch.isChecked = false }
            .show()
    }

    private fun renderCallRoleStatus() {
        if (!CallScreeningRole.isSupported(this)) return
        val held = CallScreeningRole.isHeld(this)
        findViewById<TextView>(R.id.txtCallRoleStatus).apply {
            setText(if (held) R.string.call_role_held else R.string.call_role_missing)
            setTextColor(getColor(if (held) R.color.risk_safe else R.color.risk_suspicious))
        }
        findViewById<Button>(R.id.btnEnableCallScreening)
            .setText(if (held) R.string.call_role_change else R.string.enable_call_screening)
    }

    /**
     * Debug-only shortcut for rehearsing the demo.
     *
     * The blocklist normally fills from [BlocklistSyncWorker] against a backend that is not
     * deployed, so without this there is no way to get a test number into the local list. Writes
     * straight to Room through the same [BlocklistDao] the sync path uses — same table, same type
     * tag, same normalisation — so what it produces is indistinguishable from a synced entry.
     *
     * Compiled out of release builds by the BuildConfig.DEBUG guard.
     */
    private fun setupDebugSeed() {
        val button = findViewById<Button>(R.id.btnDebugSeedNumber)
        if (!BuildConfig.DEBUG) {
            button.visibility = View.GONE
            return
        }
        button.visibility = View.VISIBLE
        button.setOnClickListener { promptForSeedNumber() }
    }

    private fun promptForSeedNumber() {
        val input = EditText(this).apply {
            inputType = android.text.InputType.TYPE_CLASS_PHONE
            hint = getString(R.string.debug_seed_hint)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.debug_seed_number)
            .setMessage(R.string.debug_seed_explain)
            .setView(input)
            .setPositiveButton(R.string.debug_seed_add) { _, _ ->
                seedNumber(input.text?.toString().orEmpty())
            }
            // Isolates "is the number in the list and matching" from "is the service being
            // invoked" — the two failures look identical from the outside (nothing happens) and
            // need completely different fixes.
            .setNeutralButton(R.string.debug_seed_test) { _, _ ->
                testLookup(input.text?.toString().orEmpty())
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * Runs the exact lookup an incoming call would, without needing a call. Reports the canonical
     * form and whether the index holds it, so a miss can be attributed to normalisation or to an
     * empty index rather than guessed at.
     */
    private fun testLookup(raw: String) {
        val normalized = PhoneNormalizer.normalize(raw)
        lifecycleScope.launch {
            val store = BlocklistStore.get(this@SettingsActivity)
            if (!store.loaded) store.warm()
            val hit = store.lookupPhone(normalized)
            AlertDialog.Builder(this@SettingsActivity)
                .setTitle(R.string.debug_seed_test)
                .setMessage(
                    getString(
                        R.string.debug_test_result,
                        raw,
                        normalized,
                        store.phoneCount,
                        if (hit != null) getString(R.string.debug_test_match)
                        else getString(R.string.debug_test_no_match)
                    )
                )
                .setPositiveButton(android.R.string.ok, null)
                .show()
        }
    }

    private fun seedNumber(raw: String) {
        if (!PhoneNormalizer.isPlausible(raw)) {
            Toast.makeText(this, R.string.debug_seed_rejected, Toast.LENGTH_LONG).show()
            return
        }
        val normalized = PhoneNormalizer.normalize(raw)
        lifecycleScope.launch {
            val stored = runCatching {
                withContext(Dispatchers.IO) {
                    AppDatabase.get(this@SettingsActivity).blocklistDao().upsert(
                        BlocklistEntity(
                            value = normalized,
                            type = BlocklistEntity.TYPE_PHONE,
                            verdict = "REPORTED_SCAM",
                            reportCount = 42,
                            firstSeen = "",
                            syncedAt = System.currentTimeMillis()
                        )
                    )
                }
                // Re-index so the very next call sees it without waiting for an app restart.
                BlocklistStore.get(this@SettingsActivity).warm()
            }.isSuccess

            Toast.makeText(
                this@SettingsActivity,
                if (stored) getString(R.string.debug_seed_done, normalized)
                else getString(R.string.debug_seed_failed),
                Toast.LENGTH_LONG
            ).show()
            renderBlocklistStatus()
        }
    }

    private fun setupToggles() {
        val snapshot = Prefs.get(this).require()
        switchEnhanced.isChecked = snapshot.enhancedChecking
        switchContribute.isChecked = snapshot.contributeReports
        switchAiAnalysis.isChecked = snapshot.aiAnalysisEnabled

        switchEnhanced.setOnCheckedChangeListener { _, checked ->
            lifecycleScope.launch { Prefs.get(this@SettingsActivity).setEnhancedChecking(checked) }
            if (checked) {
                Toast.makeText(this, R.string.enhanced_on_explain, Toast.LENGTH_LONG).show()
            } else {
                RdapClient.clearCache()
            }
        }

        switchContribute.setOnCheckedChangeListener { _, checked ->
            lifecycleScope.launch {
                Prefs.get(this@SettingsActivity).setContributeReports(checked)
                if (!checked) {
                    // Off means off: anything already staged is discarded, not held.
                    ReportQueue.get(this@SettingsActivity).clear()
                    Toast.makeText(
                        this@SettingsActivity,
                        R.string.reporting_off_cleared,
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }

        switchAiAnalysis.setOnCheckedChangeListener { _, checked ->
            if (checked) {
                // This one sends the contents of a flagged link to a third party. It gets the
                // same treatment as auto-blocking calls: explained before it is accepted, and
                // the switch snaps back if the user declines.
                confirmAiAnalysis(switchAiAnalysis)
            } else {
                lifecycleScope.launch {
                    Prefs.get(this@SettingsActivity).setAiAnalysisEnabled(false)
                }
            }
        }
    }

    private fun confirmAiAnalysis(switch: SwitchCompat) {
        AlertDialog.Builder(this)
            .setTitle(R.string.ai_analysis)
            .setMessage(R.string.ai_analysis_explain)
            .setPositiveButton(R.string.ai_analysis_accept) { _, _ ->
                lifecycleScope.launch {
                    Prefs.get(this@SettingsActivity).setAiAnalysisEnabled(true)
                }
            }
            .setNegativeButton(android.R.string.cancel) { _, _ -> switch.isChecked = false }
            .setOnCancelListener { switch.isChecked = false }
            .show()
    }

    // ------------------------------------------------------------------

    private fun renderInstallId() {
        val id = Prefs.get(this).require().installId
        txtInstallId.text = if (id.isEmpty()) {
            getString(R.string.install_id_none)
        } else {
            getString(R.string.install_id_value, id.take(16))
        }
    }

    private fun confirmResetInstallId() {
        AlertDialog.Builder(this)
            .setTitle(R.string.reset_install_id)
            .setMessage(R.string.reset_install_id_explain)
            .setPositiveButton(R.string.reset) { _, _ ->
                lifecycleScope.launch {
                    Prefs.get(this@SettingsActivity).setInstallId(InstallId.generate())
                    renderInstallId()
                    Toast.makeText(
                        this@SettingsActivity,
                        R.string.install_id_reset_done,
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun renderAllowlist() {
        val cache = VerdictCache.get(this)
        val domains = cache.allowedDomains()
        allowlistContainer.removeAllViews()
        txtAllowlistEmpty.visibility = if (domains.isEmpty()) View.VISIBLE else View.GONE

        for (domain in domains) {
            val row = layoutInflater.inflate(R.layout.item_allowlist, allowlistContainer, false)
            row.findViewById<TextView>(R.id.txtAllowedDomain).text = domain
            row.findViewById<Button>(R.id.btnRevokeDomain).setOnClickListener {
                lifecycleScope.launch {
                    cache.revoke(domain)
                    renderAllowlist()
                }
            }
            allowlistContainer.addView(row)
        }
    }

    private fun confirmClearAllowlist() {
        AlertDialog.Builder(this)
            .setTitle(R.string.clear_allowlist)
            .setMessage(R.string.clear_allowlist_explain)
            .setPositiveButton(R.string.clear) { _, _ ->
                lifecycleScope.launch {
                    VerdictCache.get(this@SettingsActivity).clearAllowlist()
                    renderAllowlist()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun renderBlocklistStatus() {
        val store = BlocklistStore.get(this)
        txtBlocklistStatus.text = if (store.size == 0) {
            getString(R.string.blocklist_empty)
        } else {
            getString(R.string.blocklist_count, store.size)
        }
    }
}
