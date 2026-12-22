package com.phishguard

import android.content.Context
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import java.io.IOException

private val Context.dataStore by preferencesDataStore(name = "scambaiter_prefs")

/**
 * DataStore-backed settings.
 *
 * DataStore is asynchronous, but [LinkInterceptorActivity] needs the chosen browser package and
 * the allow list *synchronously* to stay inside the 200 ms budget. So this class keeps a volatile
 * in-memory [Snapshot] that is warmed once on a background thread at app start and updated on
 * every write. Reads on the hot path touch memory only; the disk read only ever happens if a
 * link arrives before the warm-up finished, which is the rare cold-start case.
 */
class Prefs private constructor(private val context: Context) {

    data class Snapshot(
        val browserPackage: String = "",
        val onboardingComplete: Boolean = false,
        val enhancedChecking: Boolean = false,
        val contributeReports: Boolean = false,
        val installId: String = "",
        val allowedDomains: Set<String> = emptySet(),
        val blocklistCursor: String = "",
        /** Wall-clock time of the last blocklist sync that actually completed. 0 = never. */
        val lastBlocklistSyncMillis: Long = 0L,
        /** Language code for the warning screens ("en"/"hi"). Empty means never chosen = English. */
        val appLanguage: String = "en",
        /**
         * Whether a blocklisted caller is rejected outright rather than merely warned about.
         *
         * Ships **false** on purpose. A false positive here is a missed real call with no warning
         * shown afterwards, which is a worse failure than showing a warning about a call that turns
         * out to be fine. The user opts in from Settings after reading what it does.
         */
        val autoBlockScamCalls: Boolean = false,
        /**
         * Whether the "Explain this in detail" button appears on warning screens.
         *
         * Ships **false**. Tapping it sends the flagged URL or message to our backend, which
         * forwards it to Google's Gemini API — content leaving the device is a disclosure the
         * user has to opt into knowingly, and every other check in this app happens offline.
         * Even once on, nothing is sent until the button is actually tapped for one warning.
         */
        val aiAnalysisEnabled: Boolean = false,
        val loaded: Boolean = false
    )

    @Volatile
    var snapshot: Snapshot = Snapshot()
        private set

    val flow: Flow<Snapshot> = context.dataStore.data
        .catch { e -> if (e is IOException) emit(emptyPreferences()) else throw e }
        .map { it.toSnapshot() }

    /** Blocking warm-up. Call from a background thread at app start. */
    fun warm() {
        if (snapshot.loaded) return
        snapshot = try {
            runBlocking { context.dataStore.data.first().toSnapshot() }
        } catch (_: Exception) {
            snapshot.copy(loaded = true)
        }
    }

    /**
     * Synchronous read for the hot path. Returns the warm snapshot when available and only falls
     * back to a blocking disk read on a genuine cold start.
     */
    fun require(): Snapshot {
        if (!snapshot.loaded) warm()
        return snapshot
    }

    suspend fun setBrowserPackage(pkg: String) = update { it[KEY_BROWSER] = pkg }

    suspend fun setOnboardingComplete(done: Boolean) = update { it[KEY_ONBOARDED] = done }

    suspend fun setEnhancedChecking(enabled: Boolean) = update { it[KEY_ENHANCED] = enabled }

    suspend fun setContributeReports(enabled: Boolean) = update { it[KEY_CONTRIBUTE] = enabled }

    suspend fun setInstallId(id: String) = update { it[KEY_INSTALL_ID] = id }

    suspend fun setBlocklistCursor(cursor: String) = update { it[KEY_CURSOR] = cursor }

    /**
     * Stamped by [BlocklistSyncWorker] only when a sync run actually completed. A run that gave up
     * because the backend was unreachable deliberately leaves this alone, so the home screen shows
     * real sync health rather than "a worker fired recently".
     */
    suspend fun setLastBlocklistSync(millis: Long) = update { it[KEY_LAST_SYNC] = millis }

    /**
     * Language for the warning screens. Read fresh by [Localization.wrap] on every warning, so a
     * change here is visible on the next warning without an app restart.
     */
    suspend fun setAppLanguage(code: String) = update { it[KEY_LANGUAGE] = code }

    /** See [Snapshot.autoBlockScamCalls]. Off unless the user explicitly turns it on. */
    suspend fun setAutoBlockScamCalls(enabled: Boolean) =
        update { it[KEY_AUTO_BLOCK_CALLS] = enabled }

    /** See [Snapshot.aiAnalysisEnabled]. Off unless the user explicitly turns it on. */
    suspend fun setAiAnalysisEnabled(enabled: Boolean) = update { it[KEY_AI_ANALYSIS] = enabled }

    suspend fun allowDomain(domain: String) = update {
        it[KEY_ALLOWLIST] = (it[KEY_ALLOWLIST] ?: emptySet()) + domain.lowercase()
    }

    suspend fun revokeDomain(domain: String) = update {
        it[KEY_ALLOWLIST] = (it[KEY_ALLOWLIST] ?: emptySet()) - domain.lowercase()
    }

    suspend fun clearAllowlist() = update { it[KEY_ALLOWLIST] = emptySet() }

    private suspend fun update(block: (androidx.datastore.preferences.core.MutablePreferences) -> Unit) {
        val updated = context.dataStore.edit(block)
        snapshot = updated.toSnapshot()
    }

    private fun Preferences.toSnapshot() = Snapshot(
        browserPackage = this[KEY_BROWSER].orEmpty(),
        onboardingComplete = this[KEY_ONBOARDED] ?: false,
        enhancedChecking = this[KEY_ENHANCED] ?: false,
        contributeReports = this[KEY_CONTRIBUTE] ?: false,
        installId = this[KEY_INSTALL_ID].orEmpty(),
        allowedDomains = this[KEY_ALLOWLIST] ?: emptySet(),
        blocklistCursor = this[KEY_CURSOR].orEmpty(),
        lastBlocklistSyncMillis = this[KEY_LAST_SYNC] ?: 0L,
        appLanguage = this[KEY_LANGUAGE] ?: AppLanguage.ENGLISH.code,
        autoBlockScamCalls = this[KEY_AUTO_BLOCK_CALLS] ?: false,
        aiAnalysisEnabled = this[KEY_AI_ANALYSIS] ?: false,
        loaded = true
    )

    companion object {
        private val KEY_BROWSER = stringPreferencesKey("browser_package")
        private val KEY_ONBOARDED = booleanPreferencesKey("onboarding_complete")
        private val KEY_ENHANCED = booleanPreferencesKey("enhanced_checking")
        private val KEY_CONTRIBUTE = booleanPreferencesKey("contribute_reports")
        private val KEY_INSTALL_ID = stringPreferencesKey("install_id")
        private val KEY_ALLOWLIST = stringSetPreferencesKey("allowed_domains")
        private val KEY_CURSOR = stringPreferencesKey("blocklist_cursor")
        private val KEY_LAST_SYNC = longPreferencesKey("last_blocklist_sync")
        private val KEY_LANGUAGE = stringPreferencesKey("app_language")
        private val KEY_AUTO_BLOCK_CALLS = booleanPreferencesKey("auto_block_scam_calls")
        private val KEY_AI_ANALYSIS = booleanPreferencesKey("ai_analysis_enabled")

        @Volatile
        private var instance: Prefs? = null

        fun get(context: Context): Prefs = instance ?: synchronized(this) {
            instance ?: Prefs(context.applicationContext).also { instance = it }
        }
    }
}
