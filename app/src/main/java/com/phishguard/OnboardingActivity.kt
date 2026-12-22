package com.phishguard

import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

/**
 * First-run explanation and the default-browser request.
 *
 * Three short screens, then the ask. The ask matters more than the screens: without the browser
 * role the app intercepts nothing and is just a QR scanner, which is why [BrowserRole.isHeld]
 * is re-checked on every resume and a banner stays on the home screen until it is granted.
 */
class OnboardingActivity : AppCompatActivity() {

    private var page = 0

    private lateinit var title: TextView
    private lateinit var body: TextView
    private lateinit var step: TextView
    private lateinit var primary: Button
    private lateinit var skip: Button

    /**
     * One onboarding step.
     *
     * [action] is what the primary button does, held explicitly rather than inferred from the
     * page's index. An earlier version keyed off `pages.lastIndex`, which silently collided with
     * the call-screening page's index once that page existed — the browser-role branch became
     * unreachable and tapping "Set as default browser" just advanced the page without ever asking
     * for the role. Index arithmetic over a list whose length varies by API level is not worth the
     * two lines it saves.
     */
    private data class Step(
        val titleRes: Int,
        val bodyRes: Int,
        val buttonRes: Int,
        val action: Action
    )

    private enum class Action { NEXT, REQUEST_BROWSER, REQUEST_CALL_SCREENING }

    /**
     * The call-screening step only exists on Android 10+, where the role exists at all. On older
     * devices it is absent rather than shown-and-broken.
     */
    private val pages: List<Step> by lazy {
        val base = listOf(
            Step(R.string.onboard_1_title, R.string.onboard_1_body, R.string.onboard_next, Action.NEXT),
            Step(R.string.onboard_2_title, R.string.onboard_2_body, R.string.onboard_next, Action.NEXT),
            Step(
                R.string.onboard_3_title,
                R.string.onboard_3_body,
                R.string.onboard_set_default,
                Action.REQUEST_BROWSER
            )
        )
        if (CallScreeningRole.isSupported(this)) {
            base + Step(
                R.string.onboard_4_title,
                R.string.onboard_4_body,
                R.string.onboard_screen_calls,
                Action.REQUEST_CALL_SCREENING
            )
        } else {
            base
        }
    }

    private val callScreeningPage: Int
        get() = pages.indexOfFirst { it.action == Action.REQUEST_CALL_SCREENING }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_onboarding)

        title = findViewById(R.id.txtOnboardTitle)
        body = findViewById(R.id.txtOnboardBody)
        step = findViewById(R.id.txtOnboardStep)
        primary = findViewById(R.id.btnOnboardPrimary)
        skip = findViewById(R.id.btnOnboardSkip)

        primary.setOnClickListener {
            when (pages[page].action) {
                Action.NEXT -> {
                    page++
                    render()
                }
                Action.REQUEST_BROWSER -> BrowserRole.request(this)
                Action.REQUEST_CALL_SCREENING -> {
                    if (!CallScreeningRole.request(this)) {
                        Toast.makeText(this, R.string.call_role_unavailable, Toast.LENGTH_LONG)
                            .show()
                        finishOnboarding()
                    }
                }
            }
        }

        skip.setOnClickListener { finishOnboarding() }
        render()
    }

    override fun onResume() {
        super.onResume()
        // Returning from a role dialog is the only reliable signal of its outcome, so each step
        // re-checks its own role here and advances only when that role is actually held.
        when (pages[page].action) {
            Action.REQUEST_BROWSER -> {
                if (!BrowserRole.isHeld(this)) return
                Toast.makeText(this, R.string.role_granted, Toast.LENGTH_SHORT).show()
                if (callScreeningPage > page) {
                    page = callScreeningPage
                    render()
                } else {
                    finishOnboarding()
                }
            }

            Action.REQUEST_CALL_SCREENING -> {
                if (!CallScreeningRole.isHeld(this)) return
                Toast.makeText(this, R.string.call_role_granted, Toast.LENGTH_SHORT).show()
                finishOnboarding()
            }

            Action.NEXT -> Unit
        }
    }

    private fun render() {
        val current = pages[page]
        title.setText(current.titleRes)
        body.setText(current.bodyRes)
        primary.setText(current.buttonRes)
        primary.isEnabled = true
        step.text = getString(R.string.onboard_step, page + 1, pages.size)
        skip.setText(if (page == pages.lastIndex) R.string.onboard_later else R.string.onboard_skip)
    }

    private fun finishOnboarding() {
        lifecycleScope.launch {
            runCatching { Prefs.get(this@OnboardingActivity).setOnboardingComplete(true) }
            startActivity(Intent(this@OnboardingActivity, MainActivity::class.java))
            finish()
        }
    }
}

/**
 * Default-browser role handling, kept in one place because the API differs sharply by version.
 *
 * API 29+ has [RoleManager] and a real in-place dialog. Below that there is no role API at all,
 * so the best available move is to deep-link into the default-apps settings screen and tell the
 * user what to pick — which is why the home-screen banner explains the step rather than just
 * nagging.
 */
object BrowserRole {

    fun isHeld(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val roleManager = context.getSystemService(Context.ROLE_SERVICE) as? RoleManager
                ?: return false
            return roleManager.isRoleAvailable(RoleManager.ROLE_BROWSER) &&
                roleManager.isRoleHeld(RoleManager.ROLE_BROWSER)
        }
        // Pre-Q: infer from whether we are the resolved default for a plain https VIEW intent.
        return isDefaultBrowserLegacy(context)
    }

    private fun isDefaultBrowserLegacy(context: Context): Boolean = try {
        val intent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        @Suppress("DEPRECATION")
        val resolved = context.packageManager.resolveActivity(intent, 0)
        resolved?.activityInfo?.packageName == context.packageName
    } catch (_: Exception) {
        false
    }

    fun request(activity: AppCompatActivity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val roleManager =
                activity.getSystemService(Context.ROLE_SERVICE) as? RoleManager
            if (roleManager != null && roleManager.isRoleAvailable(RoleManager.ROLE_BROWSER)) {
                runCatching {
                    activity.startActivityForResult(
                        roleManager.createRequestRoleIntent(RoleManager.ROLE_BROWSER),
                        REQUEST_CODE
                    )
                    return
                }
            }
        }
        openDefaultAppsSettings(activity)
    }

    fun openDefaultAppsSettings(activity: AppCompatActivity) {
        val candidates = listOf(
            Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS),
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = android.net.Uri.parse("package:${activity.packageName}")
            },
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            if (runCatching { activity.startActivity(intent); true }.getOrDefault(false)) {
                Toast.makeText(activity, R.string.pick_scambaiter_as_browser, Toast.LENGTH_LONG).show()
                return
            }
        }
        Toast.makeText(activity, R.string.could_not_open_settings, Toast.LENGTH_LONG).show()
    }

    const val REQUEST_CODE = 4711
}
