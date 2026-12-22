package com.phishguard

/**
 * Brand -> canonical registrable domain.
 *
 * Two jobs:
 *  1. **Whitelist.** A URL whose eTLD+1 *equals* a canonical domain is the real thing.
 *  2. **Spoof / typosquat detection.** A host that carries a brand token but resolves to a
 *     different registrable domain is impersonation.
 *
 * Stored as pairs (not a bare list of domains) so both jobs work off one table, as the spec
 * requires. The original 22 global brands from the shipped engine are preserved verbatim at the
 * top; the Indian set is appended below.
 *
 * Canonical domains are the ones users actually land on. They are the single thing to correct if
 * a brand here ever produces a false positive.
 */
object Brands {

    /** The brand list as it shipped, kept for API compatibility with the original engine. */
    val TOP_BRANDS: List<String> = listOf(
        "google.com", "facebook.com", "apple.com", "microsoft.com", "amazon.com",
        "netflix.com", "paypal.com", "instagram.com", "twitter.com", "yahoo.com",
        "linkedin.com", "zoom.us", "chase.com", "bankofamerica.com", "wellsfargo.com",
        "citibank.com", "github.com", "gmail.com", "outlook.com", "coinbase.com",
        "binance.com", "metamask.io"
    )

    /**
     * token -> canonical registrable domain.
     *
     * A token is what an attacker puts in the host to borrow trust: `sbi-kyc-update.top`,
     * `paytm-refund.xyz`, `secure-irctc.in`.
     */
    val BRAND_DOMAINS: Map<String, String> = linkedMapOf(
        // ---- global (unchanged from the shipped engine) ----
        "google" to "google.com",
        "facebook" to "facebook.com",
        "apple" to "apple.com",
        "microsoft" to "microsoft.com",
        "amazon" to "amazon.com",
        "netflix" to "netflix.com",
        "paypal" to "paypal.com",
        "instagram" to "instagram.com",
        "twitter" to "twitter.com",
        "yahoo" to "yahoo.com",
        "linkedin" to "linkedin.com",
        "zoom" to "zoom.us",
        "chase" to "chase.com",
        "bankofamerica" to "bankofamerica.com",
        "wellsfargo" to "wellsfargo.com",
        "citibank" to "citibank.com",
        "github" to "github.com",
        "gmail" to "gmail.com",
        "outlook" to "outlook.com",
        "coinbase" to "coinbase.com",
        "binance" to "binance.com",
        "metamask" to "metamask.io",

        // ---- payments / UPI ----
        "paytm" to "paytm.com",
        "phonepe" to "phonepe.com",
        "gpay" to "google.com",
        "googlepay" to "google.com",
        "npci" to "npci.org.in",
        "bhim" to "bhimupi.org.in",

        // ---- banks ----
        "sbi" to "sbi.co.in",
        "onlinesbi" to "onlinesbi.sbi",
        "hdfcbank" to "hdfcbank.com",
        "icicibank" to "icicibank.com",
        "axisbank" to "axisbank.com",
        "kotak" to "kotak.com",
        "pnb" to "pnbindia.in",
        "bankofbaroda" to "bankofbaroda.in",
        "canarabank" to "canarabank.com",
        "unionbank" to "unionbankofindia.co.in",
        "yesbank" to "yesbank.in",
        "idfcfirstbank" to "idfcfirstbank.com",

        // ---- travel ----
        "irctc" to "irctc.co.in",
        "indianrail" to "indianrail.gov.in",

        // ---- commerce ----
        "flipkart" to "flipkart.com",
        "myntra" to "myntra.com",
        "meesho" to "meesho.com",
        "ajio" to "ajio.com",
        "swiggy" to "swiggy.com",
        "zomato" to "zomato.com",
        "blinkit" to "blinkit.com",
        "zepto" to "zeptonow.com",

        // ---- government ----
        "epfo" to "epfindia.gov.in",
        "incometax" to "incometax.gov.in",
        "uidai" to "uidai.gov.in",
        "aadhaar" to "uidai.gov.in",
        "mparivahan" to "parivahan.gov.in",
        "digilocker" to "digilocker.gov.in",
        "cybercrime" to "cybercrime.gov.in",

        // ---- finance / broking ----
        "nsdl" to "nsdl.co.in",
        "cdsl" to "cdslindia.com",
        "groww" to "groww.in",
        "zerodha" to "zerodha.com",
        "upstox" to "upstox.com",

        // ---- telecom ----
        "jio" to "jio.com",
        "airtel" to "airtel.in",
        "vodafoneidea" to "myvi.in",
        "bsnl" to "bsnl.co.in"
    )

    /** Every canonical domain, for the whitelist check. */
    val CANONICAL_DOMAINS: Set<String> = BRAND_DOMAINS.values.toSet()

    /** Confusable-folded token -> token, for homograph matching. */
    val SKELETON_INDEX: Map<String, String> =
        BRAND_DOMAINS.keys.associateBy { Confusables.skeleton(it) }

    /**
     * Tokens short enough that a naive substring search would misfire — `sbi` inside
     * `usbistro.com`, `jio` inside `rajiobserver.in`, `apl` inside `staplers.com`.
     * These are only ever matched as a whole host segment.
     */
    const val MIN_LENGTH_FOR_SUBSTRING_MATCH = 5

    fun canonicalFor(token: String): String? = BRAND_DOMAINS[token]

    /** Split a host into comparable segments: labels, then hyphen-separated parts of each. */
    fun segmentsOf(host: String): List<String> =
        host.split('.').flatMap { label -> label.split('-', '_') }.filter { it.isNotEmpty() }
}
