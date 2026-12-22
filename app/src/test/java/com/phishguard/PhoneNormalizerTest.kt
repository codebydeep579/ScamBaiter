package com.phishguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The normaliser runs on both sides of every blocklist lookup — once when a number is stored, once
 * on each incoming call. A disagreement between those two paths does not throw and does not log; it
 * just means a listed scam number never matches. These tests exist so that failure is loud.
 */
class PhoneNormalizerTest {

    @Test
    fun `the four formats a number realistically arrives in all collapse to one key`() {
        val expected = "+919876543210"
        val inputs = listOf(
            "+91 98765 43210",
            "09876543210",
            "9876543210",
            "+919876543210"
        )
        for (input in inputs) {
            assertEquals("'$input' must normalise to the shared key", expected, PhoneNormalizer.normalize(input))
        }
        // Stated as a set too: one distinct value means every path agrees.
        assertEquals(1, inputs.map { PhoneNormalizer.normalize(it) }.toSet().size)
    }

    @Test
    fun `separators and decoration are stripped`() {
        val expected = "+919876543210"
        assertEquals(expected, PhoneNormalizer.normalize("(098) 765-43210"))
        assertEquals(expected, PhoneNormalizer.normalize("+91-98765-43210"))
        assertEquals(expected, PhoneNormalizer.normalize("  98765 43210  "))
        assertEquals(expected, PhoneNormalizer.normalize("+91.98765.43210"))
        assertEquals(expected, PhoneNormalizer.normalize("0091 98765 43210"))
        assertEquals(expected, PhoneNormalizer.normalize("919876543210"))
    }

    @Test
    fun `a number that already has a country code keeps it`() {
        // The Indian default applies only when the input carries no country code of its own.
        assertEquals("+442079460958", PhoneNormalizer.normalize("+44 20 7946 0958"))
        assertEquals("+14155552671", PhoneNormalizer.normalize("+1 415 555 2671"))
        assertEquals("+6591234567", PhoneNormalizer.normalize("0065 9123 4567"))
        assertNotEquals(
            "a UK number must never be rewritten as Indian",
            "+91", PhoneNormalizer.normalize("+442079460958").take(3)
        )
    }

    @Test
    fun `storing and looking up the same number always agree`() {
        // This is the property the whole feature rests on: whatever shape it arrived in, the value
        // written to the blocklist and the value derived from an incoming call are identical.
        val stored = PhoneNormalizer.normalize("+91 98765 43210")
        val incoming = PhoneNormalizer.fromTelUri("tel:09876543210")
        assertEquals(stored, incoming)
    }

    @Test
    fun `tel uri parsing handles the shapes telecom actually hands over`() {
        assertEquals("+919876543210", PhoneNormalizer.fromTelUri("tel:+919876543210"))
        assertEquals("+919876543210", PhoneNormalizer.fromTelUri("tel:9876543210"))
        assertEquals("+919876543210", PhoneNormalizer.fromTelUri("9876543210"))
        // Withheld / unknown caller: no digits at all.
        assertEquals("", PhoneNormalizer.fromTelUri(null))
        assertEquals("", PhoneNormalizer.fromTelUri(""))
        assertEquals("", PhoneNormalizer.fromTelUri("tel:"))
    }

    @Test
    fun `normalisation is idempotent`() {
        // The store re-normalises rows on the way into the index, so feeding it already-canonical
        // values must not change them.
        for (input in listOf("+91 98765 43210", "09876543210", "+442079460958")) {
            val once = PhoneNormalizer.normalize(input)
            assertEquals(once, PhoneNormalizer.normalize(once))
        }
    }

    @Test
    fun `junk is rejected rather than stored as a key that can never match`() {
        assertFalse(PhoneNormalizer.isPlausible(""))
        assertFalse(PhoneNormalizer.isPlausible(null))
        assertFalse(PhoneNormalizer.isPlausible("12345"))
        assertFalse(PhoneNormalizer.isPlausible("not a number"))
        assertFalse(PhoneNormalizer.isPlausible("1234567890123456789"))
        assertTrue(PhoneNormalizer.isPlausible("9876543210"))
        assertTrue(PhoneNormalizer.isPlausible("+44 20 7946 0958"))
    }

    @Test
    fun `empty and malformed input never throws`() {
        for (input in listOf(null, "", "   ", "+", "++", "tel:", "abc", "()-", "+++91")) {
            PhoneNormalizer.normalize(input)
            PhoneNormalizer.isPlausible(input)
            PhoneNormalizer.fromTelUri(input)
        }
    }
    @Test
    fun `a percent-encoded tel uri normalises the same as a decoded one`() {
        // Regression. Telecom hands a call-screening service a Uri whose toString() is
        // percent-encoded, so "+" arrives as "%2B". The old code dropped the '%' and the 'B' but
        // kept the '2' as a digit, turning +919876543210 into +2919876543210 — plausible-looking,
        // perfectly stable, and matching nothing in the blocklist. No crash, no log, no match.
        val expected = "+919876543210"
        assertEquals(expected, PhoneNormalizer.fromTelUri("tel:%2B919876543210"))
        assertEquals(expected, PhoneNormalizer.fromTelUri("tel:+919876543210"))
        assertEquals(
            "encoded and decoded forms must agree",
            PhoneNormalizer.fromTelUri("tel:+919876543210"),
            PhoneNormalizer.fromTelUri("tel:%2B919876543210")
        )
        assertEquals("+442079460958", PhoneNormalizer.fromTelUri("tel:%2B442079460958"))
    }

    @Test
    fun `what is stored and what an incoming call yields are the same across every path`() {
        // The end-to-end property, stated once: whichever shape the number is reported in, and
        // whichever shape Telecom presents it in, both sides land on one key.
        val stored = listOf("+91 98765 43210", "09876543210", "9876543210", "+919876543210")
            .map { PhoneNormalizer.normalize(it) }
        val incoming = listOf("tel:%2B919876543210", "tel:+919876543210", "tel:9876543210")
            .map { PhoneNormalizer.fromTelUri(it) }
        assertEquals(1, (stored + incoming).toSet().size)
    }
}
