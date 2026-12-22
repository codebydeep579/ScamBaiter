package com.phishguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * §11 table plus the regressions that matter around it.
 *
 * Pure JVM — [PhishingEngine] has no Android imports, so no Robolectric is needed.
 */
class PhishingEngineTest {

    @Before
    fun setUp() {
        TestPsl.install()
        PhishingEngine.blocklistLookup = null
        PhishingEngine.domainAgeDaysProvider = null
        PhishingEngine.clearCaches()
    }

    private fun level(url: String): RiskLevel = PhishingEngine.verifyUrl(url).riskLevel

    private fun assertLevel(url: String, expected: RiskLevel) {
        val result = PhishingEngine.verifyUrl(url)
        assertEquals(
            "$url -> risk=${result.riskScore} reasons=${result.reasons}",
            expected,
            result.riskLevel
        )
    }

    // ---------------------------------------------------------------- table

    @Test
    fun `google_com is safe`() =
        assertLevel("https://google.com", RiskLevel.SAFE)

    @Test
    fun `paypal whitelist bypass is dangerous`() =
        assertLevel("https://paypal.com.secure-login.ru/auth", RiskLevel.DANGEROUS)

    @Test
    fun `raw ip without tls is dangerous`() =
        assertLevel("http://192.168.4.11/sbi/login", RiskLevel.DANGEROUS)

    @Test
    fun `punycode homograph is dangerous`() =
        assertLevel("https://xn--pypal-4ve.com", RiskLevel.DANGEROUS)

    @Test
    fun `typosquat with risky tld is dangerous`() =
        assertLevel("https://sbi-kyc-update.top/verify", RiskLevel.DANGEROUS)

    @Test
    fun `subdomain stacking is dangerous`() =
        assertLevel("https://a.b.c.d.e.login-secure.xyz", RiskLevel.DANGEROUS)

    @Test
    fun `at sign redirection is dangerous`() =
        assertLevel("https://user@evil.com", RiskLevel.DANGEROUS)

    @Test
    fun `bare shortener is suspicious not dangerous`() =
        assertLevel("https://bit.ly/3xYz", RiskLevel.SUSPICIOUS)

    @Test
    fun `real indian brand is not a false positive`() =
        assertLevel("https://irctc.co.in", RiskLevel.SAFE)

    // ------------------------------------------------- §5 whitelist bypass

    /**
     * The specific regression §5 calls out: the whitelist must compare the **exact registrable
     * domain**, so a brand name appearing anywhere else in the host must not grant trust.
     */
    @Test
    fun `whitelist compares exact etld plus one and not a substring`() {
        val psl = PublicSuffixList.current()

        assertEquals("secure-login.ru", psl.registrableDomain("paypal.com.secure-login.ru"))
        assertFalse(
            "paypal.com.secure-login.ru must never be whitelisted",
            PhishingEngine.isWhitelisted(psl.registrableDomain("paypal.com.secure-login.ru"))
        )
        assertFalse(PhishingEngine.isWhitelisted(psl.registrableDomain("secure-paypal.com")))
        assertFalse(PhishingEngine.isWhitelisted(psl.registrableDomain("paypal.com.evil.tk")))
        assertFalse(PhishingEngine.isWhitelisted(psl.registrableDomain("notpaypal.com")))

        // …while genuine subdomains of the real brand still are.
        assertTrue(PhishingEngine.isWhitelisted(psl.registrableDomain("login.paypal.com")))
        assertTrue(PhishingEngine.isWhitelisted(psl.registrableDomain("www.paypal.com")))

        val result = PhishingEngine.verifyUrl("https://paypal.com.secure-login.ru/auth")
        assertEquals(RiskLevel.DANGEROUS, result.riskLevel)
        assertNotEquals("must not short-circuit to the safe path", 100, result.score)
        assertTrue(result.reasons.contains(PhishingEngine.R_BRAND_SPOOF))
    }

    // ------------------------------------------------------ false positives

    @Test
    fun `ordinary sites stay safe`() {
        listOf(
            "https://www.irctc.co.in/nget/train-search",
            "https://www.flipkart.com/",
            "https://groww.in",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://github.com/anthropics",
            "https://www.zomato.com/mumbai"
        ).forEach { assertLevel(it, RiskLevel.SAFE) }
    }

    /**
     * Short brand tokens like `sbi`, `jio` and `apl` would fire constantly under a naive
     * substring search. They are only matched as whole host segments.
     */
    @Test
    fun `short brand tokens do not match inside unrelated words`() {
        assertLevel("https://usbistro.com", RiskLevel.SAFE)
        assertLevel("https://rajiobserver.in", RiskLevel.SAFE)
        assertLevel("https://www.staplers.com/products", RiskLevel.SAFE)
    }

    // ------------------------------------------------------------- signals

    @Test
    fun `homograph is matched against the brand it imitates`() {
        assertEquals("pаypal", Confusables.decodeLabel("xn--pypal-4ve"))
        assertEquals("paypal", Confusables.skeleton("xn--pypal-4ve"))

        val result = PhishingEngine.verifyUrl("https://xn--pypal-4ve.com")
        assertTrue(result.reasons.contains(PhishingEngine.R_PUNYCODE))
        assertTrue(result.reasons.contains(PhishingEngine.R_HOMOGRAPH_BRAND))
    }

    @Test
    fun `blocklist hit short circuits with the report count`() {
        PhishingEngine.blocklistLookup = { host, registrable ->
            if (host == "secure-sbi-verify.top" || registrable == "secure-sbi-verify.top") {
                PhishingEngine.BlocklistHit("secure-sbi-verify.top", "CONFIRMED_PHISHING", 214)
            } else {
                null
            }
        }

        val result = PhishingEngine.verifyUrl("https://secure-sbi-verify.top/login")
        assertEquals(RiskLevel.DANGEROUS, result.riskLevel)
        assertEquals(listOf(PhishingEngine.R_BLOCKLIST), result.reasons)
        assertTrue(result.warnings.first().contains("214 other users"))
    }

    @Test
    fun `newly registered domain is weighted heavily`() {
        PhishingEngine.domainAgeDaysProvider = { domain -> if (domain == "brandnew.com") 3 else null }
        val young = PhishingEngine.verifyUrl("https://brandnew.com/login")
        assertTrue(young.reasons.contains(PhishingEngine.R_NEW_DOMAIN))
        assertEquals(RiskLevel.DANGEROUS, young.riskLevel)

        PhishingEngine.domainAgeDaysProvider = { 900 }
        val old = PhishingEngine.verifyUrl("https://brandnew.com/login")
        assertFalse(old.reasons.contains(PhishingEngine.R_NEW_DOMAIN))
    }

    // ----------------------------------------------- preserved public API

    @Test
    fun `result keeps its original shape and safety score semantics`() {
        val result = PhishingEngine.verifyUrl("https://google.com")
        assertEquals("google.com", result.domain)
        assertTrue(result.isSafe)
        assertEquals(100, result.score)          // score is a SAFETY score, as before
        assertEquals(0, result.riskScore)
        assertEquals("SAFE", result.rating)
        assertTrue(result.warnings.isEmpty())

        // The six-argument constructor still works — callers written against the old API compile.
        val manual = PhishingEngine.Result("u", "d", true, 100, "SAFE", emptyList())
        assertEquals("u", manual.url)
        assertEquals(emptyList<String>(), manual.reasons)
    }

    @Test
    fun `preserved helpers still behave`() {
        assertEquals(1.0, PhishingEngine.calculateShannonEntropy("aabb"), 0.0001)
        assertEquals(0.0, PhishingEngine.calculateShannonEntropy(""), 0.0001)
        assertEquals(2, PhishingEngine.countOccurrences("a.b.c", "."))
        assertEquals(1, PhishingEngine.getLevenshteinDistance("paypal", "paypa1"))
        assertEquals(0, PhishingEngine.getLevenshteinDistance("sbi", "sbi"))
    }

    @Test
    fun `empty and malformed input never throws`() {
        assertTrue(PhishingEngine.verifyUrl("").isSafe)
        assertTrue(PhishingEngine.verifyUrl("   ").isSafe)
        listOf("http://", "https://", "::::", "h ttp://x", "https://[", "%%%%").forEach {
            PhishingEngine.verifyUrl(it)   // must not throw
        }
    }

    @Test
    fun `brand table stores brand to canonical domain pairs`() {
        assertEquals("irctc.co.in", Brands.BRAND_DOMAINS["irctc"])
        assertEquals("paytm.com", Brands.BRAND_DOMAINS["paytm"])
        assertEquals("paypal.com", Brands.BRAND_DOMAINS["paypal"])
        assertTrue(Brands.CANONICAL_DOMAINS.contains("uidai.gov.in"))
        // The 22 original brands are all still present.
        Brands.TOP_BRANDS.forEach { domain ->
            assertTrue("$domain missing", Brands.CANONICAL_DOMAINS.contains(domain))
        }
    }

    @Test
    fun `risk level thresholds and confirmation rule`() {
        assertEquals(RiskLevel.SAFE, RiskLevel.fromRisk(34))
        assertEquals(RiskLevel.SUSPICIOUS, RiskLevel.fromRisk(35))
        assertEquals(RiskLevel.SUSPICIOUS, RiskLevel.fromRisk(69))
        assertEquals(RiskLevel.DANGEROUS, RiskLevel.fromRisk(70))
        assertTrue(RiskLevel.DANGEROUS.requiresExtraConfirmation)
        assertFalse(RiskLevel.SUSPICIOUS.requiresExtraConfirmation)
        assertFalse(RiskLevel.SAFE.requiresExtraConfirmation)
    }
    // ------------------------------------------------------------------
    // Section 2: language-free findings
    // ------------------------------------------------------------------

    @Test
    fun `every finding carries a matching detail so it can be translated`() {
        val urls = listOf(
            "http://192.168.1.50/login",
            "https://paypal.com.secure-login.ru/verify",
            "https://xn--pypal-4ve.com",
            "https://sbi-kyc-update.top/verify",
            "https://bit.ly/3xY9zQ",
            "https://paypa1.com/login",
            "https://secure.login.account.verify.example.co.in/path"
        )
        for (url in urls) {
            val r = PhishingEngine.verifyUrl(url)
            assertEquals(
                "details must line up 1:1 with reasons for $url",
                r.reasons, r.details.map { it.code }
            )
        }
    }

    @Test
    fun `findings that interpolate values expose them as args`() {
        // Each of these messages embeds a value in its English text; the localized template needs
        // that value as a positional argument or the translation cannot say the same thing.
        val punycode = PhishingEngine.verifyUrl("https://xn--pypal-4ve.com")
            .details.first { it.code == PhishingEngine.R_PUNYCODE }
        assertEquals(1, punycode.args.size)
        assertTrue(punycode.args[0].isNotBlank())

        val tld = PhishingEngine.verifyUrl("https://sbi-kyc-update.top/verify")
            .details.first { it.code == PhishingEngine.R_RISKY_TLD }
        assertEquals(listOf("top"), tld.args)

        val spoof = PhishingEngine.verifyUrl("https://paypal.com.secure-login.ru/verify")
            .details.first {
                it.code == PhishingEngine.R_BRAND_SPOOF || it.code == PhishingEngine.R_TYPOSQUAT
            }
        assertTrue("brand findings must name the brand", spoof.args.isNotEmpty())
    }

    @Test
    fun `blocklist hit exposes count kind and verdict as args`() {
        PhishingEngine.blocklistLookup = { _, _ ->
            PhishingEngine.BlocklistHit("evil.example", "CONFIRMED_PHISHING", 7)
        }
        try {
            val detail = PhishingEngine.verifyUrl("https://evil.example/x")
                .details.single()
            assertEquals(PhishingEngine.R_BLOCKLIST, detail.code)
            assertEquals(listOf("7", "SITE", "confirmed phishing"), detail.args)
        } finally {
            PhishingEngine.blocklistLookup = null
        }
    }

    @Test
    fun `safe and empty results carry no details`() {
        assertTrue(PhishingEngine.verifyUrl("https://google.com").details.isEmpty())
        assertTrue(PhishingEngine.verifyUrl("").details.isEmpty())
    }
}
