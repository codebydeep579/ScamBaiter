package com.phishguard

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log

/**
 * Every http/https link tapped anywhere on the phone lands here first.
 *
 * The manifest registers this activity for `ACTION_VIEW` on `http` and `https` **with no host
 * filter**, which is what qualifies ScamBaiter as a browser and lets the user set it as default.
 * `MainActivity` keeps only `MAIN`/`LAUNCHER`.
 *
 * Design constraints, all of them about the 200 ms budget:
 *  - extends [Activity], not `AppCompatActivity` — no AppCompat delegate, no vector/theme
 *    inflation, no `Configuration` work on the way in;
 *  - never calls `setContentView`; there is no layout for this class at all;
 *  - no ML Kit, no Room construction, no network — [LinkGateway.inspect] is memory-only;
 *  - transparent theme + `noHistory` + `excludeFromRecents` so it is invisible and leaves no
 *    trace in the recents list;
 *  - `singleTask`, so a burst of taps reuses one instance instead of stacking.
 *
 * Everything slow (history, reporting, RDAP) is queued by the gateway *after* the hand-off.
 */
class LinkInterceptorActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No setContentView. Nothing to draw.
        handle(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent?) {
        val raw = intent?.dataString?.trim().orEmpty()

        if (raw.isEmpty()) {
            Log.w(TAG, "VIEW intent with no data")
            finishQuietly()
            return
        }

        try {
            LinkGateway.get(this).route(this, raw, LinkGateway.Channel.LINK_INTERCEPT)
        } catch (e: Exception) {
            // A crash here would swallow the user's link. Fail open to the browser instead:
            // being unable to check a link is not a reason to break their phone.
            Log.e(TAG, "verdict path failed; handing link to browser unchecked", e)
            runCatching { BrowserResolver.openInBrowser(this, raw) }
        }

        finishQuietly()
    }

    private fun finishQuietly() {
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }

    private companion object {
        const val TAG = "LinkInterceptor"
    }
}
