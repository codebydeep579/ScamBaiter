package com.phishguard

import androidx.annotation.ColorRes
import androidx.annotation.StringRes

/**
 * The Android-facing half of [RiskLevel]. Kept separate so the enum itself stays free of
 * framework imports and can be unit-tested on a plain JVM.
 */

@get:ColorRes
val RiskLevel.colorRes: Int
    get() = when (this) {
        RiskLevel.SAFE -> R.color.risk_safe
        RiskLevel.SUSPICIOUS -> R.color.risk_suspicious
        RiskLevel.DANGEROUS -> R.color.risk_dangerous
    }

@get:StringRes
val RiskLevel.labelRes: Int
    get() = when (this) {
        RiskLevel.SAFE -> R.string.risk_safe
        RiskLevel.SUSPICIOUS -> R.string.risk_suspicious
        RiskLevel.DANGEROUS -> R.string.risk_dangerous
    }

@get:StringRes
val RiskLevel.headlineRes: Int
    get() = when (this) {
        RiskLevel.SAFE -> R.string.warning_headline_safe
        RiskLevel.SUSPICIOUS -> R.string.warning_headline_suspicious
        RiskLevel.DANGEROUS -> R.string.warning_headline_dangerous
    }
