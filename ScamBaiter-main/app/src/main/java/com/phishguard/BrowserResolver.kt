package com.phishguard

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.Build
import android.util.Log
import kotlinx.coroutines.runBlocking

/**
 * Finds the browsers installed on the device and hands links to the one the user picked.
 *
 * Two things this class exists to get right:
 *
 *  1. **Never forward to ourselves.** ScamBaiter registers `VIEW`/`BROWSABLE` with no host filter,
 *     which is exactly what makes it show up in `queryIntentActivities` alongside real browsers.
 *     Handing a link back to our own package produces an infinite interception loop that looks
 *     like a frozen phone. Guarded in [availableBrowsers] when listing *and* again in
 *     [openInBrowser] immediately before `startActivity`, because the chosen package is persisted
 *     and could have been written by an older build.
 *
 *  2. **No hardcoded `com.android.chrome`.** The previous implementation assumed Chrome and fell
 *     back to a chooser when it was absent, which is wrong on any device using Samsung Internet,
 *     Firefox, Brave or a de-Googled ROM. The user's actual choice is persisted instead.
 *
 * The `<queries>` element in the manifest is load-bearing: without it `queryIntentActivities`
 * returns an empty list on Android 11+ and the picker looks broken.
 */
object BrowserResolver {

    private const val TAG = "BrowserResolver"
    private const val PROBE_URL = "https://example.com"

    data class BrowserInfo(
        val packageName: String,
        val label: String,
        val isDefault: Boolean
    )

    private fun probeIntent(): Intent =
        Intent(Intent.ACTION_VIEW, Uri.parse(PROBE_URL)).addCategory(Intent.CATEGORY_BROWSABLE)

    /**
     * Every installed browser except us, label-resolved and sorted so the list is stable.
     */
    fun availableBrowsers(context: Context): List<BrowserInfo> {
        val pm = context.packageManager
        val resolved: List<ResolveInfo> = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(
                    probeIntent(),
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(probeIntent(), PackageManager.MATCH_ALL)
            }
        } catch (e: Exception) {
            Log.w(TAG, "queryIntentActivities failed", e)
            emptyList()
        }

        val ourPackage = context.packageName
        val chosen = Prefs.get(context).require().browserPackage

        return resolved
            .asSequence()
            .mapNotNull { it.activityInfo?.packageName }
            // GUARD 1 of 2: our own package must never appear in a browser list.
            .filter { it != ourPackage }
            .distinct()
            .map { pkg ->
                BrowserInfo(
                    packageName = pkg,
                    label = labelFor(context, pkg),
                    isDefault = pkg == chosen
                )
            }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

    private fun labelFor(context: Context, pkg: String): String = try {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(pkg, 0)
        }
        pm.getApplicationLabel(info).toString()
    } catch (_: Exception) {
        pkg
    }

    /**
     * The package links should be handed to. Falls back to the first available browser when the
     * user has not chosen one yet (Settings prompts them to pick).
     */
    fun resolveTargetPackage(context: Context): String? {
        val ourPackage = context.packageName
        val chosen = Prefs.get(context).require().browserPackage
        val available = availableBrowsers(context)

        if (chosen.isNotEmpty() && chosen != ourPackage && available.any { it.packageName == chosen }) {
            return chosen
        }
        return available.firstOrNull()?.packageName
    }

    fun hasChosenBrowser(context: Context): Boolean {
        val chosen = Prefs.get(context).require().browserPackage
        return chosen.isNotEmpty() && chosen != context.packageName
    }

    suspend fun chooseBrowser(context: Context, packageName: String) {
        if (packageName == context.packageName) return
        Prefs.get(context).setBrowserPackage(packageName)
    }

    /**
     * Launch [url] in the user's browser.
     *
     * Order: chosen package -> next available browser -> system chooser. Returns false only when
     * the device genuinely has nowhere to send the link.
     */
    fun openInBrowser(context: Context, url: String): Boolean {
        val ourPackage = context.packageName
        val uri = Uri.parse(url)

        val target = resolveTargetPackage(context)
        // GUARD 2 of 2: re-checked immediately before launching, in case a stale preference or a
        // renamed package slipped through.
        if (target != null && target != ourPackage) {
            if (launch(context, uri, target)) return true
            Log.w(TAG, "chosen browser $target failed; falling back")
        }

        for (browser in availableBrowsers(context)) {
            if (browser.packageName == ourPackage || browser.packageName == target) continue
            if (launch(context, uri, browser.packageName)) {
                runCatching { runBlocking { Prefs.get(context).setBrowserPackage(browser.packageName) } }
                return true
            }
        }

        return launchChooser(context, uri)
    }

    private fun launch(context: Context, uri: Uri, packageName: String): Boolean = try {
        val intent = Intent(Intent.ACTION_VIEW, uri).apply {
            setPackage(packageName)
            addCategory(Intent.CATEGORY_BROWSABLE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        true
    } catch (e: Exception) {
        Log.w(TAG, "launch in $packageName failed", e)
        false
    }

    private fun launchChooser(context: Context, uri: Uri): Boolean = try {
        val intent = Intent(Intent.ACTION_VIEW, uri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val chooser = Intent.createChooser(intent, context.getString(R.string.open_link_in_browser))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(chooser)
        true
    } catch (e: Exception) {
        Log.w(TAG, "no browser at all", e)
        false
    }
}
