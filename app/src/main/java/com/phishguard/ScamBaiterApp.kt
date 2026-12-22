package com.phishguard

import android.app.ActivityManager
import android.app.Application
import android.content.Context
import android.os.Build
import android.util.Log
import android.webkit.WebView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Process start-up.
 *
 * Runs in both processes — the main one and `:sandbox` — so the first thing it does is work out
 * which. The sandbox process gets nothing but its WebView data-directory suffix: no DataStore, no
 * Room, no engine wiring, no network. That is the point of isolating it.
 *
 * In the main process everything heavy is pushed onto a background dispatcher so it never lands
 * on cold-start latency for an intercepted link. If a link arrives before the warm-up finishes,
 * every consumer degrades safely on its own: [PublicSuffixList] falls back to its built-in list,
 * [BlocklistStore] returns no hits, and [Prefs] does one blocking read.
 */
class ScamBaiterApp : Application() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()

        val process = currentProcessName()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && process != packageName) {
            // Must happen before any WebView is created in this process.
            runCatching { WebView.setDataDirectorySuffix(process.substringAfter(':', "sandbox")) }
        }

        if (process != packageName) {
            Log.i(TAG, "sandbox process start — no app state initialised here")
            return
        }

        scope.launch { warmUp() }
    }

    private suspend fun warmUp() {
        val started = System.currentTimeMillis()

        runCatching { Prefs.get(this).warm() }
            .onFailure { Log.w(TAG, "prefs warm failed", it) }

        runCatching {
            assets.open(PSL_ASSET).use { PublicSuffixList.install(PublicSuffixList.parse(it)) }
        }.onFailure {
            Log.w(TAG, "PSL asset missing; using built-in fallback", it)
        }

        val blocklist = BlocklistStore.get(this)
        runCatching { blocklist.warm() }

        // Wire the engine's non-blocking hooks. Both are memory reads.
        PhishingEngine.blocklistLookup = { host, registrable ->
            blocklist.lookup(host, registrable)
        }
        PhishingEngine.domainAgeDaysProvider = { registrable ->
            if (Prefs.get(this).snapshot.enhancedChecking) {
                RdapClient.cachedAgeDays(registrable)
            } else {
                null
            }
        }

        runCatching { SyncScheduler.schedule(this) }
            .onFailure { Log.w(TAG, "work scheduling failed", it) }

        Log.i(
            TAG,
            "warm-up done in ${System.currentTimeMillis() - started} ms " +
                "(psl=${PublicSuffixList.current().size}, blocklist=${blocklist.size})"
        )
    }

    private fun currentProcessName(): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return getProcessName()
        }
        val pid = android.os.Process.myPid()
        val manager = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        @Suppress("DEPRECATION")
        return manager?.runningAppProcesses
            ?.firstOrNull { it.pid == pid }
            ?.processName
            ?: packageName
    }

    private companion object {
        const val TAG = "ScamBaiterApp"
        const val PSL_ASSET = "public_suffix_list.dat"
    }
}
