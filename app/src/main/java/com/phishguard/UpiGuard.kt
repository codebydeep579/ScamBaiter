package com.phishguard

/**
 * UPI intent guard.
 *
 * A QR code that carries a `upi://pay` intent can only ever *debit* the scanner. The single most
 * common payment fraud in India is convincing someone that scanning a code will credit them —
 * a refund for a cancelled order, cashback, a lottery prize — when the code is a collect request
 * that takes the money instead. [MONEY_DIRECTION_WARNING] is shown on every amount-carrying code
 * for exactly that reason, regardless of score.
 *
 * Pure Kotlin, no Android imports, no network.
 */
object UpiGuard {

    const val MONEY_DIRECTION_WARNING =
        "Scanning a QR code never gives you money — it only sends money. " +
            "If someone told you this is a refund, cashback or prize, it is a scam."

    // Reason codes
    /** The fixed money-direction line. It carries a code so it can be translated like any other. */
    const val R_MONEY_DIRECTION = "UPI_MONEY_DIRECTION"
    const val R_INVALID_VPA = "UPI_INVALID_VPA"
    const val R_UNKNOWN_HANDLE = "UPI_UNKNOWN_HANDLE"
    const val R_REFUND_FRAMING = "UPI_REFUND_FRAMING"
    const val R_REFUND_KEYWORDS = "UPI_REFUND_KEYWORDS"
    const val R_BLOCKLISTED_VPA = "UPI_BLOCKLISTED_VPA"
    const val R_EMBEDDED_URL = "UPI_EMBEDDED_URL"
    const val R_NO_PAYEE_NAME = "UPI_NO_PAYEE_NAME"
    const val R_LARGE_AMOUNT = "UPI_LARGE_AMOUNT"

    /**
     * Live NPCI PSP handles. Not exhaustive — new handles appear regularly — so an unknown
     * handle is a *warning*, never a hard block. The blocklist sync (§8) is what keeps this
     * current in the field.
     */
    @JvmField
    val NPCI_HANDLES: Set<String> = setOf(
        // Google Pay
        "okhdfcbank", "okicici", "oksbi", "okaxis",
        // PhonePe
        "ybl", "ibl", "axl",
        // Paytm
        "paytm", "ptaxis", "ptsbi", "ptyes", "pthdfc",
        // Amazon Pay
        "apl", "yapl", "rapl",
        // WhatsApp Pay
        "waaxis", "wahdfcbank", "waicici", "wasbi",
        // BHIM / bank-native
        "upi", "sbi", "hdfcbank", "icici", "axisbank", "axisb", "kotak", "yesbank", "yesg",
        "pnb", "barodampay", "idfcbank", "indus", "federal", "cnrb", "uco", "unionbank",
        "unionbankofindia", "cboi", "mahb", "jkb", "kbl", "rbl", "dbs", "citi", "hsbc",
        "idbi", "iob", "cbin", "psb", "purz", "abfspay", "aubank", "equitas", "fbl",
        // fintech / other PSPs
        "freecharge", "airtel", "jio", "jupiteraxis", "naviaxis", "fam", "slice", "timecosmos",
        "superyes", "seyes", "goaxb", "ikwik", "yescred", "credaxis", "cred", "myicici",
        "pockets", "dlb", "tjsb", "rmhdfcbank", "okbizaxis", "waaxisbank"
    )

    /** Words that turn a debit request into a lie about a credit. */
    @JvmField
    val REFUND_KEYWORDS: List<String> = listOf(
        "refund", "cashback", "cash back", "prize", "lottery", "reward", "winner", "won",
        "bonus", "lucky", "jackpot", "claim", "gift", "gift card", "scratch", "offer",
        "kyc", "verify", "verification", "penalty", "fine", "electricity bill"
    )

    private val VPA_PATTERN = Regex("^[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$")

    // ------------------------------------------------------------------

    data class UpiRequest(
        val raw: String,
        val payeeVpa: String,
        val payeeName: String,
        val amountRaw: String,
        val amount: Double?,
        val currency: String,
        val note: String,
        val merchantCode: String,
        val merchantName: String,
        val transactionRef: String,
        val embeddedUrl: String
    ) {
        val handle: String get() = payeeVpa.substringAfterLast('@', "").lowercase()
        val localPart: String get() = payeeVpa.substringBeforeLast('@', payeeVpa)
        val hasAmount: Boolean get() = amount != null && amount > 0.0
    }

    data class UpiVerdict(
        val request: UpiRequest,
        val riskLevel: RiskLevel,
        val riskScore: Int,
        /** Always begins with [MONEY_DIRECTION_WARNING] when the code carries an amount. */
        val warnings: List<String>,
        val reasons: List<String>,
        val handleRecognised: Boolean,
        val linkedUrlResult: PhishingEngine.Result?,
        /**
         * Language-free form of [warnings]: a code plus the values interpolated into the English
         * text, so [UpiWarningActivity] can render a localized template instead. Defaulted, so
         * existing callers and tests are unaffected.
         */
        val details: List<PhishingEngine.Detail> = emptyList()
    )

    // ------------------------------------------------------------------

    fun isUpiUri(raw: String): Boolean =
        raw.trim().startsWith("upi://", ignoreCase = true) ||
            raw.trim().startsWith("upi:", ignoreCase = true)

    fun isValidVpa(vpa: String): Boolean = VPA_PATTERN.matches(vpa.trim())

    fun isKnownHandle(handle: String): Boolean = NPCI_HANDLES.contains(handle.lowercase())

    /**
     * Parse a `upi://pay?…` URI. Returns null when the string is not a UPI intent at all.
     * Never throws on malformed input — a half-broken URI still yields whatever fields parsed,
     * because the scoring below wants to see the broken ones.
     */
    fun parse(raw: String): UpiRequest? {
        val trimmed = raw.trim()
        if (!isUpiUri(trimmed)) return null

        val query = trimmed.substringAfter('?', "")
        val params = HashMap<String, String>()
        if (query.isNotEmpty()) {
            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val key = pair.substringBefore('=', pair).lowercase()
                val value = if (pair.contains('=')) pair.substringAfter('=') else ""
                if (key.isNotEmpty() && !params.containsKey(key)) params[key] = decode(value)
            }
        }

        val amountRaw = params["am"].orEmpty()
        return UpiRequest(
            raw = trimmed,
            payeeVpa = params["pa"].orEmpty().trim(),
            payeeName = params["pn"].orEmpty().trim(),
            amountRaw = amountRaw,
            amount = amountRaw.toDoubleOrNull(),
            currency = params["cu"].orEmpty().ifEmpty { "INR" }.uppercase(),
            note = params["tn"].orEmpty().trim(),
            merchantCode = params["mc"].orEmpty().trim(),
            merchantName = params["mn"].orEmpty().trim(),
            transactionRef = params["tr"].orEmpty().trim(),
            embeddedUrl = params["url"].orEmpty().trim()
        )
    }

    /**
     * Score a UPI intent.
     *
     * @param describedAsRefund true when the user told us (via the scanner prompt) that this code
     *        was presented to them as a refund, cashback or prize. That claim plus a debit is the
     *        signature of the fraud, so it is weighted heavily.
     * @param vpaBlocklistLookup local blocklist probe for the VPA, non-blocking.
     */
    fun evaluate(
        raw: String,
        describedAsRefund: Boolean = false,
        vpaBlocklistLookup: ((String) -> PhishingEngine.BlocklistHit?)? = null
    ): UpiVerdict? {
        val request = parse(raw) ?: return null

        val warnings = ArrayList<String>(6)
        val reasons = ArrayList<String>(6)
        val details = ArrayList<PhishingEngine.Detail>(6)
        var risk = 0
        var floor = 0

        // The line that matters most, first, whenever money can actually move.
        if (request.hasAmount) {
            warnings += MONEY_DIRECTION_WARNING
            details += PhishingEngine.Detail(R_MONEY_DIRECTION)
        }

        // --- VPA syntax ---
        if (request.payeeVpa.isEmpty() || !isValidVpa(request.payeeVpa)) {
            warnings += "• Malformed UPI ID: '${request.payeeVpa}' is not a valid VPA. " +
                "A genuine UPI ID looks like name@bank."
            reasons += R_INVALID_VPA
            details += PhishingEngine.Detail(R_INVALID_VPA, listOf(request.payeeVpa))
            risk += 40
            floor = maxOf(floor, 70)
        }

        // --- handle against the NPCI list ---
        val handleRecognised = request.handle.isNotEmpty() && isKnownHandle(request.handle)
        if (request.handle.isNotEmpty() && !handleRecognised) {
            warnings += "• Unrecognised bank handle '@${request.handle}'. " +
                "This is not one of the UPI handles we know about — check it against the app " +
                "your payee says they use."
            reasons += R_UNKNOWN_HANDLE
            details += PhishingEngine.Detail(R_UNKNOWN_HANDLE, listOf(request.handle))
            risk += 30
        }

        // --- blocklist ---
        val hit = vpaBlocklistLookup?.invoke(request.payeeVpa.lowercase())
        if (hit != null) {
            warnings += "• Reported by ${hit.reportCount} other users. This UPI ID is on the " +
                "ScamBaiter community blocklist (${hit.verdict.replace('_', ' ').lowercase()})."
            reasons += R_BLOCKLISTED_VPA
            details += PhishingEngine.Detail(
                R_BLOCKLISTED_VPA,
                listOf(hit.reportCount.toString(), hit.verdict.replace('_', ' ').lowercase())
            )
            risk += 60
            floor = maxOf(floor, 90)
        }

        // --- refund framing ---
        val haystack = buildString {
            append(request.note.lowercase()).append(' ')
            append(request.payeeName.lowercase()).append(' ')
            append(request.localPart.lowercase()).append(' ')
            append(request.merchantName.lowercase())
        }
        val matched = REFUND_KEYWORDS.filter { haystack.contains(it) }
        if (matched.isNotEmpty()) {
            warnings += "• The payee or the note mentions " +
                matched.distinct().take(3).joinToString(", ") { "\"$it\"" } +
                ". Money is leaving your account, not arriving in it."
            reasons += R_REFUND_KEYWORDS
            details += PhishingEngine.Detail(
                R_REFUND_KEYWORDS,
                listOf(matched.distinct().take(3).joinToString(", ") { "\"$it\"" })
            )
            risk += 50
            if (request.hasAmount) floor = maxOf(floor, 75)
        }

        if (describedAsRefund) {
            warnings += "• You said this code was presented as a refund, cashback or prize. " +
                "A UPI QR code cannot credit you. This is a debit request."
            reasons += R_REFUND_FRAMING
            details += PhishingEngine.Detail(R_REFUND_FRAMING)
            risk += 50
            if (request.hasAmount) floor = maxOf(floor, 90)
        }

        // --- payee identity ---
        if (request.payeeName.isEmpty() && request.merchantName.isEmpty()) {
            warnings += "• No payee name in the code, so there is nothing to check the UPI ID " +
                "against. Confirm who '${request.payeeVpa}' is before paying."
            reasons += R_NO_PAYEE_NAME
            details += PhishingEngine.Detail(R_NO_PAYEE_NAME, listOf(request.payeeVpa))
            risk += 10
        }

        val amount = request.amount
        if (amount != null && amount >= 10000) {
            warnings += "• Large amount: ${formatAmount(amount, request.currency)} will leave " +
                "your account in one tap."
            reasons += R_LARGE_AMOUNT
            details += PhishingEngine.Detail(
                R_LARGE_AMOUNT, listOf(formatAmount(amount, request.currency))
            )
            risk += 10
        }

        // --- embedded url, run through the same engine ---
        var linked: PhishingEngine.Result? = null
        if (request.embeddedUrl.isNotEmpty()) {
            linked = PhishingEngine.verifyUrl(request.embeddedUrl)
            if (linked.riskLevel != RiskLevel.SAFE) {
                warnings += "• The code also carries a link (${linked.domain}) that scores " +
                    "${linked.riskLevel.name.lowercase()} on its own."
                reasons += R_EMBEDDED_URL
                details += PhishingEngine.Detail(
                    R_EMBEDDED_URL, listOf(linked.domain, linked.riskLevel.name)
                )
                risk += if (linked.riskLevel == RiskLevel.DANGEROUS) 40 else 20
                if (linked.riskLevel == RiskLevel.DANGEROUS) floor = maxOf(floor, 75)
            }
        }

        risk = maxOf(risk, floor).coerceIn(0, 100)
        return UpiVerdict(
            request = request,
            riskLevel = RiskLevel.fromRisk(risk),
            riskScore = risk,
            warnings = warnings,
            reasons = reasons,
            handleRecognised = handleRecognised,
            linkedUrlResult = linked,
            details = details
        )
    }

    fun formatAmount(amount: Double, currency: String): String {
        val symbol = if (currency == "INR") "₹" else "$currency "
        return if (amount == amount.toLong().toDouble()) {
            "$symbol${groupIndian(amount.toLong())}"
        } else {
            "$symbol${groupIndian(amount.toLong())}.${
                ((amount - amount.toLong()) * 100).toInt().toString().padStart(2, '0')
            }"
        }
    }

    /** 1,23,456 rather than 123,456 — the grouping the payee actually reads in. */
    private fun groupIndian(value: Long): String {
        val s = value.toString()
        if (s.length <= 3) return s
        val head = s.substring(0, s.length - 3)
        val tail = s.substring(s.length - 3)
        val sb = StringBuilder()
        var count = 0
        for (i in head.length - 1 downTo 0) {
            sb.append(head[i])
            count++
            if (count % 2 == 0 && i != 0) sb.append(',')
        }
        return sb.reverse().toString() + "," + tail
    }

    private fun decode(value: String): String = try {
        java.net.URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
    } catch (_: Exception) {
        value
    }
}
