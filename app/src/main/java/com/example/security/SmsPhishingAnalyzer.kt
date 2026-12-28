package com.example.security

import java.util.Locale

/**
 * Analyzes incoming and inbox SMS messages for:
 * - Sender Blacklist / Whitelist precedence (confirmed phishing URLs still warn!)
 * - Phishing URLs & direct APK drops
 * - OTP / PIN / KYC theft lures (English, Bengali, Banglish)
 * - Spam / lottery / crypto-doubling / fake courier fee / Telegram scam lures
 */
class SmsPhishingAnalyzer(
    private val urlScanner: UrlPhishingScanner,
) {

    @Volatile
    private var senderBlacklist: Set<String> = emptySet()

    @Volatile
    private var senderWhitelist: Set<String> = emptySet()

    @Volatile
    private var feedSpamSenders: Set<String> = emptySet()

    fun updateSenderRules(
        blacklistedSenders: Set<String>,
        whitelistedSenders: Set<String>,
        knownSpamSenders: Set<String> = emptySet(),
    ) {
        senderBlacklist = blacklistedSenders.mapNotNull(::normalizeSender).toSet()
        senderWhitelist = whitelistedSenders.mapNotNull(::normalizeSender).toSet()
        feedSpamSenders = knownSpamSenders.mapNotNull(::normalizeSender).toSet()
    }

    data class SmsScanResult(
        val sender: String,
        val body: String,
        val threatClass: DomainThreatEngine.ThreatClass,
        val riskScore: Int,
        val isSpam: Boolean = false,
        val matchedSenderRule: String? = null, // BLACKLIST, WHITELIST, SPAM_FEED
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
        val normSender = normalizeSender(sender)
        val reasons = mutableListOf<String>()
        var score = 0
        var isSpam = false
        var matchedRule: String? = null

        val urls = urlScanner.extractUrlsFromText(normalizedBody)
        val scannedUrls = urls.map { urlScanner.scan(it) }
        val flaggedUrls = scannedUrls.filter {
            it.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS ||
                it.threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS
        }

        val hasMaliciousUrl = flaggedUrls.any { it.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS }

        // 1. Confirmed sender blacklist or global spam feed
        if (normSender != null && senderBlacklist.contains(normSender)) {
            matchedRule = "BLACKLIST"
            score = maxOf(score, 85)
            isSpam = true
            reasons += "Sender is on your SMS Blacklist."
        } else if (normSender != null && feedSpamSenders.contains(normSender)) {
            matchedRule = "SPAM_FEED"
            score = maxOf(score, 75)
            isSpam = true
            reasons += "Sender matched known spam/scam feed."
        }

        // 2. Trusted sender whitelist (NEVER silently hides a confirmed malicious phishing link!)
        val onWhitelist = normSender != null && senderWhitelist.contains(normSender)
        if (onWhitelist && !hasMaliciousUrl && matchedRule == null) {
            return SmsScanResult(
                sender = sender.ifBlank { "Unknown Sender" },
                body = normalizedBody,
                threatClass = DomainThreatEngine.ThreatClass.SAFE,
                riskScore = 0,
                isSpam = false,
                matchedSenderRule = "WHITELIST",
                extractedUrls = urls,
                flaggedUrls = emptyList(),
                reasons = listOf("Trusted sender on your SMS Whitelist."),
                timestampMs = timestampMs,
            )
        }

        // 3. URL threat signals
        val maxUrlScore = scannedUrls.maxOfOrNull { it.riskScore } ?: 0
        if (hasMaliciousUrl) {
            score = maxOf(score, 90, maxUrlScore)
            reasons += if (onWhitelist) {
                "Whitelisted sender overridden: message contains confirmed phishing/malware link."
            } else {
                "Contains confirmed phishing, malware, or dangerous APK link."
            }
        } else if (flaggedUrls.isNotEmpty()) {
            score = maxOf(score, 55, maxUrlScore)
            reasons += "Contains suspicious or shortened link."
        }

        // 4. Content heuristics (English + Bengali + Banglish)
        val urgencyHit = URGENCY_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val credentialHit = CREDENTIAL_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val rewardHit = REWARD_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val spamPromoHit = SPAM_PROMO_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }
        val brandHit = BRAND_KEYWORDS.any { lowerBody.contains(it) || normalizedBody.contains(it) }

        if (credentialHit && (urgencyHit || urls.isNotEmpty())) {
            score += 35
            reasons += "Requests PIN/OTP/password or account verification with urgency or link."
        }
        if (brandHit && isNumericOrPersonalSender(sender) && (urls.isNotEmpty() || credentialHit || urgencyHit)) {
            score += 30
            reasons += "Personal phone number impersonating a bank, MFS, courier, or government service."
        }
        if (rewardHit && (urls.isNotEmpty() || spamPromoHit)) {
            score += 30
            isSpam = true
            reasons += "Lottery/bonus/cash-prize spam lure detected."
        }
        if (spamPromoHit) {
            score += 25
            isSpam = true
            reasons += "Common spam pattern (easy income, crypto doubling, betting, or fake parcel fee)."
        }
        if (urgencyHit && urls.isNotEmpty() && reasons.none { it.contains("urgency") }) {
            score += 20
            reasons += "Account suspension urgency paired with link."
        }

        val clampedScore = score.coerceIn(0, 100)
        val threatClass = when {
            hasMaliciousUrl || clampedScore >= 75 -> DomainThreatEngine.ThreatClass.MALICIOUS
            flaggedUrls.isNotEmpty() || clampedScore >= 35 -> DomainThreatEngine.ThreatClass.SUSPICIOUS
            else -> DomainThreatEngine.ThreatClass.SAFE
        }

        return SmsScanResult(
            sender = sender.ifBlank { "Unknown Sender" },
            body = normalizedBody,
            threatClass = threatClass,
            riskScore = clampedScore,
            isSpam = isSpam,
            matchedSenderRule = matchedRule,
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
        fun normalizeSender(raw: String): String? {
            val cleaned = raw.trim().replace(" ", "").replace("-", "")
            if (cleaned.isEmpty()) return null
            // Keep leading + for E.164 phone numbers; lowercase alphanumeric sender IDs
            return if (cleaned.matches(Regex("^\\+?\\d{6,15}$"))) {
                cleaned
            } else {
                cleaned.lowercase(Locale.ROOT)
            }
        }

        private val BRAND_KEYWORDS = listOf(
            "bkash", "nagad", "rocket", "upay", "dbbl", "dutch-bangla", "sonali", "brac bank",
            "islami bank", "pathao", "sundarban", "redx", "desco", "wasa", "dpdc", "nid", "police",
            "বিকাশ", "নগদ", "রকেট", "উপায়", "ব্যাংক", "কুরিয়ার", "পুলিশ", "বিদ্যুৎ",
        )
        private val CREDENTIAL_KEYWORDS = listOf(
            "pin", "otp", "password", "passcode", "kyc", "nid", "verify", "verification",
            "পিন", "ওটিপি", "পাসওয়ার্ড", "যাচাই", "কেওয়াইসি", "এনআইডি",
        )
        private val URGENCY_KEYWORDS = listOf(
            "blocked", "suspend", "deactivat", "locked", "urgent", "immediately", "24 hours",
            "expire", "close", "disconnected", "arrest", "fine",
            "বন্ধ", "স্থগিত", "লক", "জরুরি", "এখনই", "ব্লক", "সংযোগ বিচ্ছিন্ন", "জরিমানা",
        )
        private val REWARD_KEYWORDS = listOf(
            "lottery", "winner", "congrat", "bonus", "free cash", "claim", "reward", "jackpot", "prize",
            "লটারি", "বোনাস", "পুরস্কার", "জিতেছেন", "অভিনন্দন", "টাকা পাবেন",
        )
        private val SPAM_PROMO_KEYWORDS = listOf(
            "telegram", "whatsapp me", "earn daily", "double your money", "crypto profit",
            "casino", "betting", "1xbet", "baji", "parcel held", "customs fee", "work from home",
            "ঘরে বসে আয়", "দৈনিক আয়", "ক্যাসিনো", "জুয়া", "পার্সেল আটকে",
        )
    }
}
