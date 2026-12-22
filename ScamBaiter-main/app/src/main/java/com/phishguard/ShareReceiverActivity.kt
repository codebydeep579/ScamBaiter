package com.phishguard

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Toast

/**
 * "Share -> ScamBaiter" from any app.
 *
 * WhatsApp, Instagram and Facebook open links in their own embedded WebView. No `ACTION_VIEW`
 * intent is ever fired, so interception is impossible there by design — no amount of manifest
 * work changes that. The honest answer is a manual path, and this is it: the user long-presses
 * the message, taps Share, picks ScamBaiter, and gets the identical verdict.
 *
 * Same [LinkGateway] call as the interceptor. One code path, three entry points.
 */
class ShareReceiverActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val shared = when (intent?.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
            else -> ""
        }

        val candidate = UrlNormalizer.firstUrlIn(shared)
        if (candidate.isEmpty()) {
            Toast.makeText(this, R.string.no_link_in_shared_text, Toast.LENGTH_LONG).show()
            finish()
            return
        }

        LinkGateway.get(this).route(this, candidate, LinkGateway.Channel.SHARE)
        finish()
    }
}
