package com.phishguard

import android.annotation.SuppressLint
import android.os.Bundle
import android.view.View
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

/**
 * Read-only preview of a page we have already decided is hostile.
 *
 * ### The vulnerability this fixes
 * The previous configuration combined `setAllowFileAccess(true)`,
 * `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)` and enabled
 * JavaScript. That combination switches off same-origin enforcement for file-scheme content: a
 * page loaded here could read arbitrary files out of the app's own sandbox — cookies, DataStore,
 * the Room database — and POST them anywhere. We were loading *known phishing pages* into it.
 *
 * On top of that, `shouldOverrideUrlLoading` returned true and called `loadUrl` for **any**
 * scheme, so `file://`, `content://`, `intent://` and `javascript:` navigations were all honoured.
 *
 * ### What it does now
 *  - every file/content access flag off, universal access off;
 *  - JavaScript and DOM storage off, databases off, no form data, no cache;
 *  - cookies rejected globally for this process, and cache/storage wiped on create *and* destroy;
 *  - navigation restricted to http/https — everything else is refused and reported;
 *  - downloads blocked outright via `setDownloadListener`;
 *  - runs in its own `:sandbox` process (see the manifest), so even a WebView RCE lands in a
 *    process that holds no user data and can be killed independently;
 *  - a permanent red banner that cannot be dismissed.
 */
class SandboxActivity : AppCompatActivity() {

    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_sandbox)

        val url = intent.getStringExtra(LinkGateway.EXTRA_URL).orEmpty()
        if (!UrlNormalizer.isWebScheme(url)) {
            Toast.makeText(this, R.string.sandbox_bad_scheme, Toast.LENGTH_LONG).show()
            finish()
            return
        }

        findViewById<TextView>(R.id.txtSandboxUrl).text = url
        findViewById<View>(R.id.btnSandboxClose).setOnClickListener { finish() }

        webView = findViewById(R.id.sandboxWebView)
        hardenCookies()
        hardenSettings(webView.settings)
        wipeState()

        webView.webViewClient = SandboxWebViewClient()
        webView.setDownloadListener { downloadUrl, _, _, _, _ ->
            // A phishing page's "download the app to verify" step ends here.
            Toast.makeText(this, R.string.sandbox_download_blocked, Toast.LENGTH_LONG).show()
            android.util.Log.w(TAG, "blocked download: ${downloadUrl.take(120)}")
        }
        webView.isVerticalScrollBarEnabled = true
        webView.loadUrl(url)
    }

    private fun hardenCookies() {
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(false)
        cookies.setAcceptThirdPartyCookies(webView, false)
        cookies.removeAllCookies(null)
        cookies.flush()
    }

    private fun hardenSettings(settings: WebSettings) {
        settings.javaScriptEnabled = false
        settings.javaScriptCanOpenWindowsAutomatically = false
        settings.domStorageEnabled = false
        settings.databaseEnabled = false

        // The four that mattered.
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        @Suppress("DEPRECATION")
        settings.allowFileAccessFromFileURLs = false
        @Suppress("DEPRECATION")
        settings.allowUniversalAccessFromFileURLs = false

        settings.cacheMode = WebSettings.LOAD_NO_CACHE
        settings.saveFormData = false
        settings.setGeolocationEnabled(false)
        settings.mediaPlaybackRequiresUserGesture = true
        settings.setSupportMultipleWindows(false)
        settings.loadsImagesAutomatically = true
        settings.blockNetworkImage = false
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.userAgentString = settings.userAgentString + " ScamBaiter-Sandbox"
    }

    private fun wipeState() {
        webView.clearCache(true)
        webView.clearFormData()
        webView.clearHistory()
        webView.clearSslPreferences()
        WebStorage.getInstance().deleteAllData()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (webView.canGoBack()) webView.goBack() else super.onBackPressed()
    }

    override fun onDestroy() {
        runCatching {
            wipeState()
            CookieManager.getInstance().removeAllCookies(null)
            CookieManager.getInstance().flush()
            webView.loadUrl("about:blank")
            (webView.parent as? android.view.ViewGroup)?.removeView(webView)
            webView.destroy()
        }
        super.onDestroy()
    }

    /**
     * Navigation allowlist. Anything that is not http/https is refused before the WebView sees it.
     */
    private inner class SandboxWebViewClient : WebViewClient() {

        override fun shouldOverrideUrlLoading(
            view: WebView,
            request: WebResourceRequest
        ): Boolean = handleNavigation(request.url?.toString().orEmpty())

        // The pre-API-24 overload. Kept so the scheme allowlist applies on minSdk 24 devices
        // whose WebView provider still calls the string form.
        @Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
        override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean =
            handleNavigation(url.orEmpty())

        private fun handleNavigation(target: String): Boolean {
            if (UrlNormalizer.isWebScheme(target)) {
                // Let the WebView load it itself; returning false keeps history intact and avoids
                // the re-entrant loadUrl the previous implementation used.
                return false
            }
            android.util.Log.w(TAG, "blocked non-web navigation: ${target.take(120)}")
            runOnUiThread {
                Toast.makeText(
                    this@SandboxActivity,
                    getString(R.string.sandbox_blocked_scheme, target.substringBefore(':')),
                    Toast.LENGTH_LONG
                ).show()
            }
            return true
        }

        override fun onReceivedSslError(
            view: WebView?,
            handler: android.webkit.SslErrorHandler?,
            error: android.net.http.SslError?
        ) {
            // Never proceed. A hostile page with a broken certificate gets no exception.
            handler?.cancel()
            Toast.makeText(this@SandboxActivity, R.string.sandbox_ssl_error, Toast.LENGTH_LONG).show()
        }
    }

    private companion object {
        const val TAG = "Sandbox"
    }
}
