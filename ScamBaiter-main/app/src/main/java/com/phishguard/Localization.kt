package com.phishguard

import android.content.Context
import android.content.res.Configuration
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import java.util.Locale

/**
 * The languages the warning screens can render in.
 *
 * Deliberately a short, closed list rather than "whatever locales exist". Every entry here has to
 * be proofread by a human before it ships, so adding one is a decision, not a config change.
 */
enum class AppLanguage(val code: String, val tag: String) {
    ENGLISH("en", "en"),
    HINDI("hi", "hi");

    val locale: Locale get() = Locale.forLanguageTag(tag)

    companion object {
        /** Unknown or empty codes fall back to English rather than throwing. */
        fun fromCode(code: String?): AppLanguage =
            values().firstOrNull { it.code.equals(code, ignoreCase = true) } ?: ENGLISH
    }
}

/**
 * Turns the stored language preference into a [Context] whose `getString` resolves against
 * `values-hi/` instead of the device locale.
 *
 * ### Why a wrapped Context rather than `AppCompatDelegate.setApplicationLocales`
 * The per-app locale API recreates activities and, below API 33, leans on a compat layer that
 * persists its own state. This app only translates two screens and needs the change to take effect
 * on the *next warning* without touching anything already on screen. Wrapping the base context of
 * those two activities does exactly that and nothing more.
 *
 * ### Why this satisfies "live, not cached"
 * [wrap] reads [Prefs] at the moment it is called, and it is called from `attachBaseContext`, which
 * Android runs every single time one of these activities is created. Warning activities are created
 * fresh per warning, so flipping the toggle in Settings is visible on the very next link with no
 * restart. Nothing caches the language in a field.
 */
object Localization {

    /** The language currently selected, read fresh from the warm [Prefs] snapshot. */
    fun current(context: Context): AppLanguage =
        AppLanguage.fromCode(Prefs.get(context).require().appLanguage)

    /** Wrap [base] so resource lookups resolve in the currently selected language. */
    fun wrap(base: Context): Context = wrap(base, current(base))

    fun wrap(base: Context, language: AppLanguage): Context {
        // Note: no Locale.setDefault here. That mutates process-global state and would leak this
        // screen's language into every other component, including background workers.
        val config = Configuration(base.resources.configuration)
        config.setLocale(language.locale)
        return base.createConfigurationContext(config)
    }
}

/**
 * Renders a [PhishingEngine.Detail] into display text in the context's language.
 *
 * The engines emit English in `warnings` because that text also feeds history rows and threat-intel
 * reports, where a stable language matters. The screens render from `details` instead — a reason
 * code plus the values that were interpolated — so a translation never requires touching scoring.
 *
 * [render] returns null for a code with no template, and callers fall back to the engine's English
 * string. That fallback is why a missing entry degrades to "one English line among Hindi ones"
 * rather than a blank space or a crash — visible in testing, harmless in the field.
 */
object ReasonText {

    /** Codes whose template is a plural, keyed on the first argument. */
    private val PLURALS: Map<String, Int> = mapOf(
        PhishingEngine.R_NEW_DOMAIN to R.plurals.reason_new_domain,
        PhishingEngine.R_BLOCKLIST to R.plurals.reason_blocklist,
        UpiGuard.R_BLOCKLISTED_VPA to R.plurals.reason_upi_blocklisted_vpa
    )

    /**
     * Every non-plural code the two engines can emit.
     *
     * This table is the thing that breaks when someone adds a finding and forgets the string, so
     * `PhishingEngineTest` asserts it covers every `R_*` constant the engines declare.
     */
    private val TEMPLATES: Map<String, Int> = mapOf(
        PhishingEngine.R_INSECURE_HTTP to R.string.reason_insecure_http,
        PhishingEngine.R_IP_DOMAIN to R.string.reason_ip_domain,
        PhishingEngine.R_SHORTENED to R.string.reason_shortened,
        PhishingEngine.R_BRAND_SPOOF to R.string.reason_brand_spoof,
        PhishingEngine.R_TYPOSQUAT to R.string.reason_typosquat,
        PhishingEngine.R_HOMOGRAPH_BRAND to R.string.reason_homograph_brand,
        PhishingEngine.R_URGENCY to R.string.reason_urgency,
        PhishingEngine.R_RANDOM_DOMAIN to R.string.reason_random_domain,
        PhishingEngine.R_SUBDOMAINS to R.string.reason_subdomains,
        PhishingEngine.R_AT_SYMBOL to R.string.reason_at_symbol,
        PhishingEngine.R_PUNYCODE to R.string.reason_punycode,
        PhishingEngine.R_RISKY_TLD to R.string.reason_risky_tld,

        UpiGuard.R_MONEY_DIRECTION to R.string.reason_upi_money_direction,
        UpiGuard.R_INVALID_VPA to R.string.reason_upi_invalid_vpa,
        UpiGuard.R_UNKNOWN_HANDLE to R.string.reason_upi_unknown_handle,
        UpiGuard.R_REFUND_KEYWORDS to R.string.reason_upi_refund_keywords,
        UpiGuard.R_REFUND_FRAMING to R.string.reason_upi_refund_framing,
        UpiGuard.R_NO_PAYEE_NAME to R.string.reason_upi_no_payee_name,
        UpiGuard.R_LARGE_AMOUNT to R.string.reason_upi_large_amount,
        UpiGuard.R_EMBEDDED_URL to R.string.reason_upi_embedded_url
    )

    /** Reason codes this table knows how to render. Used by the coverage test. */
    val supportedCodes: Set<String> get() = TEMPLATES.keys + PLURALS.keys

    /**
     * @return the localized, bulleted line, or null when [detail] has no template.
     */
    fun render(context: Context, detail: PhishingEngine.Detail): String? {
        val body = renderBody(context, detail) ?: return null
        return context.getString(R.string.bullet_prefix, body)
    }

    private fun renderBody(context: Context, detail: PhishingEngine.Detail): String? {
        PLURALS[detail.code]?.let { return renderPlural(context, it, detail) }
        val res: Int = TEMPLATES[detail.code] ?: return null
        return formatOrNull(context, res, localizedArgs(context, detail))
    }

    private fun renderPlural(
        context: Context,
        @PluralsRes res: Int,
        detail: PhishingEngine.Detail
    ): String? {
        val count = detail.args.firstOrNull()?.toIntOrNull() ?: return null
        val args = localizedArgs(context, detail).toMutableList()
        args[0] = count // the plural template takes %1$d
        return try {
            context.resources.getQuantityString(res, count, *args.toTypedArray())
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Substitutes any argument that is itself a translatable token.
     *
     * Two engines pass enum-ish values through `args` — the blocklist entry kind (`UPI`/`SITE`) and
     * a [RiskLevel] name — and those must not reach the screen as raw English identifiers.
     */
    private fun localizedArgs(context: Context, detail: PhishingEngine.Detail): List<Any> =
        detail.args.map { arg ->
            when (arg) {
                "UPI" -> context.getString(R.string.blocklist_kind_upi)
                "SITE" -> context.getString(R.string.blocklist_kind_site)
                RiskLevel.SAFE.name -> context.getString(R.string.risk_safe)
                RiskLevel.SUSPICIOUS.name -> context.getString(R.string.risk_suspicious)
                RiskLevel.DANGEROUS.name -> context.getString(R.string.risk_dangerous)
                else -> arg
            }
        }

    private fun formatOrNull(context: Context, @StringRes res: Int, args: List<Any>): String? = try {
        if (args.isEmpty()) context.getString(res) else context.getString(res, *args.toTypedArray())
    } catch (_: Exception) {
        // A template/argument-count mismatch must not take down a security warning.
        null
    }

    /**
     * Renders a whole finding list, falling back to the engine's English line for any code without
     * a template so the user never sees a gap where a reason should be.
     */
    fun renderAll(
        context: Context,
        details: List<PhishingEngine.Detail>,
        fallback: List<String>
    ): List<String> {
        if (details.isEmpty()) return fallback
        return details.mapIndexed { index, detail ->
            render(context, detail) ?: fallback.getOrNull(index) ?: detail.code
        }
    }
}

/**
 * Intent transport for [PhishingEngine.Detail].
 *
 * Details cross a process boundary as a plain string list rather than as Parcelable, so the engine
 * stays free of Android types and remains testable on a bare JVM.
 */
object DetailCodec {

    private const val SEP = '' // unit separator: cannot occur in a host, VPA or brand name

    fun encode(details: List<PhishingEngine.Detail>): ArrayList<String> =
        ArrayList(details.map { detail ->
            (listOf(detail.code) + detail.args).joinToString(SEP.toString())
        })

    fun decode(encoded: List<String>?): List<PhishingEngine.Detail> =
        encoded.orEmpty().mapNotNull { row ->
            val parts = row.split(SEP)
            val code = parts.firstOrNull().orEmpty()
            if (code.isEmpty()) null else PhishingEngine.Detail(code, parts.drop(1))
        }
}
