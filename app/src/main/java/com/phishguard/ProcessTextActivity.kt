package com.phishguard

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Toast

/**
 * "Check with ScamBaiter" in the text-selection menu, anywhere on the phone.
 *
 * The second manual fallback for apps that never fire an `ACTION_VIEW` intent. Select the link
 * text in an SMS, an email, an in-app WebView, a screenshot OCR result — anything with selectable
 * text — and the option appears in the floating toolbar.
 *
 * `PROCESS_TEXT_READ_ONLY` is declared true in the manifest because we never modify the
 * selection; that also keeps the entry out of edit-only contexts where it would be noise.
 */
class ProcessTextActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val selected = when (intent?.action) {
            Intent.ACTION_PROCESS_TEXT ->
                intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
            else -> ""
        }

        val candidate = UrlNormalizer.firstUrlIn(selected)
        if (candidate.isEmpty()) {
            Toast.makeText(this, R.string.no_link_in_selection, Toast.LENGTH_LONG).show()
            finish()
            return
        }

        LinkGateway.get(this).route(this, candidate, LinkGateway.Channel.PROCESS_TEXT)
        finish()
    }
}
