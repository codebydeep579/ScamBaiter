package com.phishguard

/**
 * Three-state verdict derived from the engine's risk score.
 *
 * The engine's [PhishingEngine.Result.score] is a *safety* score (100 = safest), which is the
 * historical meaning in this codebase and is preserved. Risk is simply `100 - score`, and the
 * thresholds below are the ones the original engine already used to build its `rating` string:
 *
 *   risk >= 70  -> DANGEROUS
 *   risk >= 35  -> SUSPICIOUS
 *   else        -> SAFE
 */
enum class RiskLevel {
    SAFE,
    SUSPICIOUS,
    DANGEROUS;

    /**
     * Whether the "open anyway" affordance needs a second, deliberate confirmation tap.
     * Only DANGEROUS links get the two-step treatment; SUSPICIOUS opens on a single tap.
     */
    val requiresExtraConfirmation: Boolean
        get() = this == DANGEROUS

    companion object {
        const val THRESHOLD_DANGEROUS = 70
        const val THRESHOLD_SUSPICIOUS = 35

        /** @param risk 0..100 where 100 is maximally dangerous. */
        fun fromRisk(risk: Int): RiskLevel = when {
            risk >= THRESHOLD_DANGEROUS -> DANGEROUS
            risk >= THRESHOLD_SUSPICIOUS -> SUSPICIOUS
            else -> SAFE
        }

        /** @param safetyScore 0..100 where 100 is safest (the engine's `Result.score`). */
        fun fromSafetyScore(safetyScore: Int): RiskLevel = fromRisk(100 - safetyScore)

        fun fromRating(rating: String): RiskLevel =
            entries.firstOrNull { it.name == rating.uppercase() } ?: SUSPICIOUS
    }
}
