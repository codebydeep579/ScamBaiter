package com.phishguard

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The loop guard, on a real device.
 *
 * ScamBaiter registers `VIEW`/`BROWSABLE` with no host filter, which is exactly what makes it
 * appear in `queryIntentActivities` next to Chrome and Firefox. If it ever forwards a link to
 * itself, [LinkInterceptorActivity] receives it again and the phone appears to freeze. These
 * tests assert the guard at both of the places [BrowserResolver] applies it — when listing, and
 * again immediately before launching.
 */
@RunWith(AndroidJUnit4::class)
class BrowserResolverTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Test
    fun availableBrowsersNeverIncludesOurOwnPackage() {
        val browsers = BrowserResolver.availableBrowsers(context)
        browsers.forEach { browser ->
            assertNotEquals(
                "BrowserResolver listed our own package — this would loop forever",
                context.packageName,
                browser.packageName
            )
        }
        assertFalse(browsers.any { it.packageName == context.packageName })
    }

    @Test
    fun weAreActuallyInTheSystemsBrowserListSoTheTestIsMeaningful() {
        // If the app did not resolve for a plain https VIEW intent it could not be set as the
        // default browser at all, and the assertion above would be vacuously true.
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        @Suppress("DEPRECATION")
        val all = context.packageManager.queryIntentActivities(probe, 0)
            .mapNotNull { it.activityInfo?.packageName }
        assertTrue(
            "ScamBaiter must resolve for https VIEW or it cannot be a default browser",
            all.contains(context.packageName)
        )
    }

    @Test
    fun resolveTargetPackageNeverReturnsOurOwnPackage() {
        assertNotEquals(context.packageName, BrowserResolver.resolveTargetPackage(context))
    }

    @Test
    fun aPoisonedPreferencePointingAtUsIsIgnored() {
        val prefs = Prefs.get(context)
        val original = prefs.require().browserPackage
        try {
            // Simulate a stale preference written by an older build.
            runBlocking { prefs.setBrowserPackage(context.packageName) }

            assertNotEquals(
                "a stored preference naming us must not be honoured",
                context.packageName,
                BrowserResolver.resolveTargetPackage(context)
            )
            assertFalse(BrowserResolver.hasChosenBrowser(context))
        } finally {
            runBlocking { prefs.setBrowserPackage(original) }
        }
    }

    @Test
    fun chooseBrowserRefusesToSelectUs() {
        val prefs = Prefs.get(context)
        val original = prefs.require().browserPackage
        try {
            runBlocking { BrowserResolver.chooseBrowser(context, context.packageName) }
            assertNotEquals(context.packageName, prefs.require().browserPackage)
        } finally {
            runBlocking { prefs.setBrowserPackage(original) }
        }
    }
}
