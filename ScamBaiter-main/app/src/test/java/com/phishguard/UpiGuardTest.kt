package com.phishguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class UpiGuardTest {

    @Before
    fun setUp() {
        TestPsl.install()
        PhishingEngine.blocklistLookup = null
    }

    /** The §11 row: a debit dressed up as a refund. */
    @Test
    fun `refund framing in the vpa is dangerous`() {
        val verdict = UpiGuard.evaluate("upi://pay?pa=refund@ybl&am=4999")
        assertNotNull(verdict)
        verdict!!
        assertEquals(RiskLevel.DANGEROUS, verdict.riskLevel)
        assertTrue(verdict.reasons.contains(UpiGuard.R_REFUND_KEYWORDS))
        assertEquals(4999.0, verdict.request.amount!!, 0.001)
    }

    /**
     * The mandatory line. Shown on every amount-carrying code, including ones that score clean —
     * the fraud works on technically valid codes.
     */
    @Test
    fun `money direction warning is always first when an amount is present`() {
        val scam = UpiGuard.evaluate("upi://pay?pa=refund@ybl&am=4999")!!
        assertEquals(UpiGuard.MONEY_DIRECTION_WARNING, scam.warnings.first())

        val ordinary = UpiGuard.evaluate(
            "upi://pay?pa=chaiwala@oksbi&pn=Chai%20Point&am=40&cu=INR&tn=Tea"
        )!!
        assertEquals(RiskLevel.SAFE, ordinary.riskLevel)
        assertTrue(ordinary.warnings.contains(UpiGuard.MONEY_DIRECTION_WARNING))

        // No amount in the code means nothing is being debited yet, so the line is not shown.
        val noAmount = UpiGuard.evaluate("upi://pay?pa=chaiwala@oksbi&pn=Chai%20Point")!!
        assertFalse(noAmount.warnings.contains(UpiGuard.MONEY_DIRECTION_WARNING))
    }

    @Test
    fun `user saying it was a refund escalates hard`() {
        val plain = UpiGuard.evaluate("upi://pay?pa=store@okaxis&pn=Store&am=2500")!!
        val claimed = UpiGuard.evaluate(
            "upi://pay?pa=store@okaxis&pn=Store&am=2500",
            describedAsRefund = true
        )!!
        assertTrue(claimed.riskScore > plain.riskScore)
        assertEquals(RiskLevel.DANGEROUS, claimed.riskLevel)
        assertTrue(claimed.reasons.contains(UpiGuard.R_REFUND_FRAMING))
    }

    @Test
    fun `npci handles are recognised and unknown ones warn`() {
        assertTrue(UpiGuard.isKnownHandle("okhdfcbank"))
        assertTrue(UpiGuard.isKnownHandle("oksbi"))
        assertTrue(UpiGuard.isKnownHandle("ybl"))
        assertTrue(UpiGuard.isKnownHandle("paytm"))
        assertTrue(UpiGuard.isKnownHandle("apl"))
        assertFalse(UpiGuard.isKnownHandle("notabank"))

        val unknown = UpiGuard.evaluate("upi://pay?pa=someone@notabank&pn=X&am=100")!!
        assertTrue(unknown.reasons.contains(UpiGuard.R_UNKNOWN_HANDLE))
        assertFalse(unknown.handleRecognised)
    }

    @Test
    fun `vpa syntax is validated`() {
        assertTrue(UpiGuard.isValidVpa("someone@oksbi"))
        assertTrue(UpiGuard.isValidVpa("a.b-c_d@ybl"))
        assertFalse(UpiGuard.isValidVpa("notavpa"))
        assertFalse(UpiGuard.isValidVpa("@ybl"))
        assertFalse(UpiGuard.isValidVpa("x@"))
        assertFalse(UpiGuard.isValidVpa("x@@y"))

        val malformed = UpiGuard.evaluate("upi://pay?pa=notavpa&am=100")!!
        assertEquals(RiskLevel.DANGEROUS, malformed.riskLevel)
        assertTrue(malformed.reasons.contains(UpiGuard.R_INVALID_VPA))
    }

    @Test
    fun `blocklisted vpa is reported with the count`() {
        val verdict = UpiGuard.evaluate(
            raw = "upi://pay?pa=fraudster@ybl&pn=Shop&am=500",
            vpaBlocklistLookup = { vpa ->
                if (vpa == "fraudster@ybl") {
                    PhishingEngine.BlocklistHit("fraudster@ybl", "CONFIRMED_FRAUD", 61)
                } else {
                    null
                }
            }
        )!!
        assertEquals(RiskLevel.DANGEROUS, verdict.riskLevel)
        assertTrue(verdict.reasons.contains(UpiGuard.R_BLOCKLISTED_VPA))
        assertTrue(verdict.warnings.any { it.contains("61 other users") })
    }

    @Test
    fun `embedded url is run through the engine too`() {
        val verdict = UpiGuard.evaluate(
            "upi://pay?pa=x@ybl&am=10&url=https%3A%2F%2Fsbi-kyc-update.top%2Fverify"
        )!!
        assertNotNull(verdict.linkedUrlResult)
        assertEquals(RiskLevel.DANGEROUS, verdict.linkedUrlResult!!.riskLevel)
        assertTrue(verdict.reasons.contains(UpiGuard.R_EMBEDDED_URL))
    }

    @Test
    fun `parsing extracts every field and decodes them`() {
        val request = UpiGuard.parse(
            "upi://pay?pa=merchant@okicici&pn=Big%20Bazaar&am=1250.50&cu=INR" +
                "&tn=Order%20991&mc=5411&tr=TXN123"
        )!!
        assertEquals("merchant@okicici", request.payeeVpa)
        assertEquals("Big Bazaar", request.payeeName)
        assertEquals(1250.50, request.amount!!, 0.001)
        assertEquals("INR", request.currency)
        assertEquals("Order 991", request.note)
        assertEquals("5411", request.merchantCode)
        assertEquals("TXN123", request.transactionRef)
        assertEquals("okicici", request.handle)
        assertEquals("merchant", request.localPart)
    }

    @Test
    fun `amounts are grouped the indian way`() {
        assertEquals("₹4,999", UpiGuard.formatAmount(4999.0, "INR"))
        assertEquals("₹1,23,456", UpiGuard.formatAmount(123456.0, "INR"))
        assertEquals("₹40", UpiGuard.formatAmount(40.0, "INR"))
    }

    @Test
    fun `non upi input is ignored`() {
        assertNull(UpiGuard.parse("https://example.com"))
        assertNull(UpiGuard.evaluate("https://example.com"))
        assertTrue(UpiGuard.isUpiUri("upi://pay?pa=a@ybl"))
        assertFalse(UpiGuard.isUpiUri("https://upi.example.com"))
    }

    @Test
    fun `malformed upi never throws`() {
        listOf(
            "upi://pay",
            "upi://pay?",
            "upi://pay?&&&",
            "upi://pay?pa=&am=",
            "upi://pay?am=notanumber&pa=x@ybl"
        ).forEach { UpiGuard.evaluate(it) }
    }
    @Test
    fun `money direction warning carries its own reason code for translation`() {
        val v = UpiGuard.evaluate("upi://pay?pa=someone@okaxis&pn=Someone&am=500.00&cu=INR")!!
        assertTrue(
            "the fixed money-direction line must be a coded detail, not just raw English",
            v.details.any { it.code == UpiGuard.R_MONEY_DIRECTION }
        )
        assertTrue(v.warnings.first() == UpiGuard.MONEY_DIRECTION_WARNING)
    }

    @Test
    fun `upi findings carry details with the values their text interpolates`() {
        val v = UpiGuard.evaluate(
            "upi://pay?pa=refund.dept@unknownpsp&pn=Refund%20Dept&am=25000&cu=INR",
            describedAsRefund = true
        )!!
        val byCode = v.details.associateBy { it.code }

        assertTrue(byCode.containsKey(UpiGuard.R_UNKNOWN_HANDLE))
        assertEquals(listOf("unknownpsp"), byCode[UpiGuard.R_UNKNOWN_HANDLE]!!.args)

        assertTrue(byCode.containsKey(UpiGuard.R_LARGE_AMOUNT))
        assertTrue(byCode[UpiGuard.R_LARGE_AMOUNT]!!.args.single().contains("25"))

        assertTrue(byCode.containsKey(UpiGuard.R_REFUND_FRAMING))
        assertTrue(byCode.containsKey(UpiGuard.R_REFUND_KEYWORDS))
    }

    @Test
    fun `details never outnumber warnings`() {
        // The money-direction line is one warning and one detail; every other finding adds one of
        // each. A mismatch means a finding was added without a code, which would leave that line
        // untranslatable.
        val v = UpiGuard.evaluate("upi://pay?pa=bad@@vpa&am=100")!!
        assertTrue(v.details.size <= v.warnings.size)
    }
}
