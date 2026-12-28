package com.example.security

import java.util.Locale

/**
 * Analyzes incoming and inbox SMS messages for phishing URLs, OTP/PIN theft lures,
 * APK drop links, and Bangladesh financial brand scams (English + Bengali + Banglish).
 */
class SmsPhishingAnalyzer(
    private val urlScanner: UrlPhishingScanner,
) {

    data class SmsScanResult(
        val sender: String,
        val body: String,
        val threatClass: DomainThreatEngine.ThreatClass,
        val riskScore: Int,
        val extractedUrls: List<String>,
        val flaggedUrls: List<UrlPhishingScanner.ScanResult>,
        val reasons: List<String>,
        val timestampMs: Long = System.currentTimeMillis(),
    ) {
        val shouldAlert: Boolean
            get() = threatClass == DomainThreatEngine.ThreatClass.MALICIOUS ||
                threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS
    }

    fun analyze(
        sender: String,
        body: String,
        timestampMs: Long = System.currentTimeMillis(),
    ): SmsScanResult {
        val normalizedBody = body.trim()
        val lowerBody = normalizedBody.lowercase(Locale.ROOT)
        val reasons = mutableListOf<String>()
        var score = 0

        val urls = urlScanner.extractUrlsFromText(normalizedBody)
        val scannedUrls = urls.map { urlScanner.scan(it) }
        val flaggedUrls = scannedUrls.filter {
            it.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS ||
                it.threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS
        }

        val maxUrlScore = scannedUrls.maxOfOrNull { it.riskScore } ?: 0
        if (flaggedUrls.any { it.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS }) {
            score = maxOf(score, 90, maxUrlScore)
            reasons += "Contains confirmed phishing, malware, or dangerous APK link."
        } else if (flaggedUrls.isNotEmpty()) {
            score = maxOf(score, 55, maxUrlScore)
            reasons += "Contains suspicious or shortened link."
        }

        // English + Banglish + Bengali scam / credential-lure keywords
        val urgencyHit = URGENCY_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val credentialHit = CREDENTIAL_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val rewardHit = REWARD_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val brandHit = BRAND_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }

        if (credentialHit && (urgencyHit || urls.isNotEmpty())) {
            score += 35
            reasons += "Requests PIN/OTP/password or account verification with urgency or link."
        }
        if (brandHit && isNumericOrPersonalSender(sender) && (urls.isNotEmpty() || credentialHit || urgencyHit)) {
            score += 30
            reasons += "Personal phone number impersonating a bank/MFS brand."
        }
        if (rewardHit && urls.isNotEmpty()) {
            score += 25
            reasons += "Lottery/bonus/cash-prize lure paired with an external link."
        }
        if (urgencyHit && urls.isNotEmpty() && reasons.isEmpty()) {
            score += 20
            reasons += "Account suspension urgency paired with link."
        }

        val clampedScore = score.coerceIn(0, 100)
        val threatClass = when {
            flaggedUrls.any { it.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS } || clampedScore >= 75 ->
                DomainThreatEngine.ThreatClass.MALICIOUS
            flaggedUrls.isNotEmpty() || clampedScore >= 35 ->
                DomainThreatEngine.ThreatClass.SUSPICIOUS
            else -> DomainThreatEngine.ThreatClass.SAFE
        }

        return SmsScanResult(
            sender = sender.ifBlank { "Unknown Sender" },
            body = normalizedBody,
            threatClass = threatClass,
            riskScore = clampedScore,
            extractedUrls = urls,
            flaggedUrls = flaggedUrls,
            reasons = reasons.distinct(),
            timestampMs = timestampMs,
        )
    }

    private fun isNumericOrPersonalSender(sender: String): Boolean {
        val cleaned = sender.trim().replace(" ", "").replace("-", "")
        return cleaned.matches(Regex("^\\+?\\d{10,15}$"))
    }

    companion object {
        private val BRAND_KEYWORDS = listOf(
            "bkash", "nagad", "rocket", "upay", "dbbl", "dutch-bangla", "sonali", "brac bank",
            "বিকাশ", "নগদ", "রকেট", "উপায়", "ব্যাংক",
        )
        private val CREDENTIAL_KEYWORDS = listOf(
            "pin", "otp", "password", "passcode", "kyc", "nid", "verify", "verification",
            "পিন", "ওটিপি", "পাসওয়ার্ড", "যাচাই", "কেওয়াইসি", "এনআইডি",
        )
        private val URGENCY_KEYWORDS = listOf(
            "blocked", "suspend", "deactivat", "locked", "urgent", "immediately", "24 hours", "expire", "close",
            "বন্ধ", "স্থগিত", "লক", "জরুরি", "এখনই", "ব্লক",
        )
        private val REWARD_KEYWORDS = listOf(
            "lottery", "winner", "congrat", "bonus", "free cash", "claim", "reward", "jackpot", "prize",
            "লটারি", "বোনাস", "পুরস্কার", "জিতেছেন", "অভিনন্দন", "টাকা পাবেন",
        )
    }
}
