package com.phishguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PublicSuffixListTest {

    private lateinit var psl: PublicSuffixList

    @Before
    fun setUp() {
        TestPsl.install()
        psl = PublicSuffixList.current()
    }

    @Test
    fun `bundled list actually loaded`() {
        assertTrue("expected the real PSL, got the fallback", psl.size > 5000)
        assertTrue(PublicSuffixList.isInstalled())
    }

    @Test
    fun `registrable domain handles multi label suffixes`() {
        assertEquals("example.com", psl.registrableDomain("www.example.com"))
        assertEquals("example.co.uk", psl.registrableDomain("www.a.b.example.co.uk"))
        assertEquals("irctc.co.in", psl.registrableDomain("irctc.co.in"))
        assertEquals("irctc.co.in", psl.registrableDomain("www.irctc.co.in"))
        assertEquals("sbi.co.in", psl.registrableDomain("retail.onlinesbi.sbi.co.in"))
        assertEquals("secure-login.ru", psl.registrableDomain("paypal.com.secure-login.ru"))
        assertEquals("login-secure.xyz", psl.registrableDomain("a.b.c.d.e.login-secure.xyz"))
    }

    @Test
    fun `public suffix lookup`() {
        assertEquals("com", psl.publicSuffixOf("example.com"))
        assertEquals("co.uk", psl.publicSuffixOf("example.co.uk"))
        assertEquals("co.in", psl.publicSuffixOf("irctc.co.in"))
    }

    @Test
    fun `primary label is the one left of the suffix`() {
        assertEquals("example", psl.primaryLabelOf("www.example.co.uk"))
        assertEquals("irctc", psl.primaryLabelOf("www.irctc.co.in"))
        assertEquals("login-secure", psl.primaryLabelOf("a.b.c.d.e.login-secure.xyz"))
    }

    @Test
    fun `ip literals are passed through untouched`() {
        assertEquals("192.168.4.11", psl.registrableDomain("192.168.4.11"))
        assertEquals("8.8.8.8", psl.registrableDomain("8.8.8.8"))
    }

    @Test
    fun `wildcard and exception rules are honoured`() {
        // *.ck is a wildcard rule, !www.ck the exception carved out of it.
        assertEquals("ck", psl.publicSuffixOf("www.ck"))
        assertEquals("www.ck", psl.registrableDomain("www.ck"))
        assertEquals("foo.ck", psl.publicSuffixOf("foo.ck"))
    }

    @Test
    fun `private section keeps hosting sites separable`() {
        // Each github.io / web.app site is its own registrable domain, so one can be blocklisted
        // without condemning the whole platform.
        assertEquals("attacker.github.io", psl.registrableDomain("attacker.github.io"))
        assertEquals("victim.github.io", psl.registrableDomain("victim.github.io"))
    }

    @Test
    fun `unknown tld falls back to the last label`() {
        assertEquals("nonexistenttld", psl.publicSuffixOf("host.nonexistenttld"))
        assertEquals("host.nonexistenttld", psl.registrableDomain("host.nonexistenttld"))
    }

    @Test
    fun `empty and odd input does not throw`() {
        assertEquals("", psl.registrableDomain(""))
        assertEquals("", psl.registrableDomain("   "))
        psl.registrableDomain(".")
        psl.registrableDomain("...")
        psl.publicSuffixOf("a..b")
    }

    @Test
    fun `fallback list still answers the common cases`() {
        val fallback = PublicSuffixList.fallback()
        assertEquals("example.com", fallback.registrableDomain("www.example.com"))
        assertEquals("irctc.co.in", fallback.registrableDomain("www.irctc.co.in"))
    }
}
