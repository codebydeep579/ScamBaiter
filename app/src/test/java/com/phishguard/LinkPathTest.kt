package com.phishguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The pieces of the shared verdict path that do not need a Context: URL extraction (which is what
 * ShareReceiverActivity and ProcessTextActivity feed the gateway) and the offline halves of the
 * shortener resolver and the RDAP client.
 */
class LinkPathTest {

    @Before
    fun setUp() = TestPsl.install()

    // -------------------------------------------------------- UrlNormalizer

    @Test
    fun `first url is pulled out of shared message text`() {
        assertEquals(
            "http://sbi-kyc.top/x",
            UrlNormalizer.firstUrlIn("Sir your KYC expired click http://sbi-kyc.top/x now!")
        )
        assertEquals(
            "https://example.com/a",
            UrlNormalizer.firstUrlIn("see (https://example.com/a) for details.")
        )
        assertEquals("", UrlNormalizer.firstUrlIn("no link here at all"))
    }

    @Test
    fun `a upi intent in shared text outranks an http link`() {
        val extracted = UrlNormalizer.firstUrlIn("pay here upi://pay?pa=a@ybl or https://x.com")
        assertTrue(extracted.startsWith("upi://"))
    }

    @Test
    fun `normalisation adds a scheme, undoes defanging and trims punctuation`() {
        assertEquals("https://example.com/x", UrlNormalizer.normalize("example.com/x"))
        assertEquals("https://evil.com", UrlNormalizer.normalize("hxxps://evil[.]com"))
        assertEquals("http://evil.com", UrlNormalizer.normalize("hxxp://evil[.]com"))
        assertEquals("https://example.com/a", UrlNormalizer.normalize("https://example.com/a)."))
        assertEquals("", UrlNormalizer.normalize("   "))
    }

    @Test
    fun `host extraction survives credentials, ports and junk`() {
        assertEquals("evil.com", UrlNormalizer.hostOf("https://user:pw@evil.com:8443/x"))
        assertEquals("example.com", UrlNormalizer.hostOf("example.com/path"))
    }

    @Test
    fun `only http and https count as web schemes`() {
        assertTrue(UrlNormalizer.isWebScheme("https://x.com"))
        assertTrue(UrlNormalizer.isWebScheme("http://x.com"))
        assertFalse(UrlNormalizer.isWebScheme("intent://evil#Intent;end"))
        assertFalse(UrlNormalizer.isWebScheme("file:///data/data/com.phishguard/x"))
        assertFalse(UrlNormalizer.isWebScheme("javascript:alert(1)"))
        assertFalse(UrlNormalizer.isWebScheme("upi://pay?pa=a@ybl"))
    }

    // --------------------------------------------------------- LinkResolver

    @Test
    fun `resolver refuses non web input without touching the network`() {
        val resolution = LinkResolver.resolveBlocking("intent://evil#Intent;end")
        assertFalse(resolution.succeeded)
        assertEquals("not an http(s) URL", resolution.failureReason)
    }

    @Test
    fun `resolver limits are what the spec asks for`() {
        assertEquals(5, LinkResolver.MAX_REDIRECTS)
        assertEquals(3000, LinkResolver.TIMEOUT_MS)
    }

    @Test
    fun `rescore is a no-op for links that were never shortened`() {
        val result = PhishingEngine.verifyUrl("https://example.com")
        val (rescored, resolution) = LinkResolver.resolveAndRescoreBlocking(result)
        // No network in unit tests: resolution fails and the original verdict must survive intact.
        assertFalse(resolution.succeeded && resolution.changed)
        assertEquals(result.url, rescored.url)
    }

    // ----------------------------------------------------------- RdapClient

    @Test
    fun `registration date is parsed and expiration is not confused for it`() {
        val json = """
            {"events":[
              {"eventAction":"expiration","eventDate":"2027-08-01T09:12:00Z"},
              {"eventAction":"registration","eventDate":"2026-08-01T09:12:00Z"}
            ]}
        """.trimIndent()
        val parsed = RdapClient.parseRegistrationDate(json)
        assertEquals(RdapClient.parseIso8601("2026-08-01T09:12:00Z"), parsed)
    }

    @Test
    fun `reversed key order and missing events are both handled`() {
        assertEquals(
            RdapClient.parseIso8601("2026-08-01T00:00:00Z"),
            RdapClient.parseRegistrationDate(
                """{"events":[{"eventDate":"2026-08-01T00:00:00Z","eventAction":"registration"}]}"""
            )
        )
        assertNull(RdapClient.parseRegistrationDate("""{"events":[]}"""))
        assertNull(RdapClient.parseRegistrationDate("not json at all"))
    }

    @Test
    fun `cached age read is safe before anything is fetched`() {
        RdapClient.clearCache()
        assertNull(RdapClient.cachedAgeDays("example.com"))
        assertFalse(RdapClient.hasAnswerFor("example.com"))
    }

    // ------------------------------------------------------------ InstallId

    @Test
    fun `install id is a random hash, not a device identifier`() {
        val a = InstallId.generate()
        val b = InstallId.generate()
        assertEquals(64, a.length)
        assertTrue(a.all { it in "0123456789abcdef" })
        assertTrue("two installs must not collide", a != b)
    }

    @Test
    fun `url hashing is stable and does not leak the url`() {
        val url = "https://secure-sbi-verify.top/login?token=abc"
        assertEquals(InstallId.hashUrl(url), InstallId.hashUrl(url))
        assertFalse(InstallId.hashUrl(url).contains("sbi"))
        assertEquals(64, InstallId.hashUrl(url).length)
    }
}
