package com.example.security

import java.net.IDN
import java.util.Locale

/**
 * Pure Kotlin domain normalization and threat classification engine (zero VPN dependency).
 *
 * Precedence (highest -> lowest):
 * 1. Confirmed Global Threat DB (malicious/phishing) -> ALWAYS MALICIOUS (cannot be bypassed by allowlist).
 * 2. User Custom Blacklist -> MALICIOUS.
 * 3. User Custom Whitelist -> SAFE (only when not a confirmed global threat).
 * 4. Suspicious DB / Lookalike, Homoglyph & BD Brand Phishing Heuristics -> SUSPICIOUS.
 * 5. Verified Safe DB -> SAFE.
 * 6. Unknown -> UNKNOWN (never auto-classified as malicious).
 */
class DomainThreatEngine {

    enum class ThreatClass {
        SAFE,
        SUSPICIOUS,
        MALICIOUS,
        UNKNOWN,
    }

    enum class RuleSource {
        GLOBAL_MALWARE_DB,
        GLOBAL_PHISHING_DB,
        GLOBAL_SUSPICIOUS_DB,
        HEURISTIC_PHISHING,
        USER_BLACKLIST,
        USER_WHITELIST,
        KNOWN_SAFE_DB,
        DEFAULT_UNKNOWN,
    }

    data class Decision(
        val domain: String,
        val threatClass: ThreatClass,
        val source: RuleSource,
        val reason: String,
        val whitelistOverriddenByThreatDb: Boolean = false,
    ) {
        val isDangerous: Boolean get() = threatClass == ThreatClass.MALICIOUS
        val isSuspicious: Boolean get() = threatClass == ThreatClass.SUSPICIOUS
        val shouldAlert: Boolean get() = isDangerous || isSuspicious
    }

    @Volatile
    private var snapshot: RuleSnapshot = RuleSnapshot()

    private data class RuleSnapshot(
        val maliciousDomains: Set<String> = emptySet(),
        val phishingDomains: Set<String> = emptySet(),
        val suspiciousDomains: Set<String> = emptySet(),
        val safeDomains: Set<String> = emptySet(),
        val userBlacklist: Set<String> = emptySet(),
        val userWhitelist: Set<String> = emptySet(),
    )

    fun updateRules(
        maliciousDomains: Set<String>,
        phishingDomains: Set<String>,
        suspiciousDomains: Set<String> = emptySet(),
        safeDomains: Set<String> = emptySet(),
        userBlacklist: Set<String>,
        userWhitelist: Set<String>,
    ) {
        snapshot = RuleSnapshot(
            maliciousDomains = maliciousDomains.mapNotNull(::normalizeDomain).toSet(),
            phishingDomains = phishingDomains.mapNotNull(::normalizeDomain).toSet(),
            suspiciousDomains = suspiciousDomains.mapNotNull(::normalizeDomain).toSet(),
            safeDomains = safeDomains.mapNotNull(::normalizeDomain).toSet(),
            userBlacklist = userBlacklist.mapNotNull(::normalizeDomain).toSet(),
            userWhitelist = userWhitelist.mapNotNull(::normalizeDomain).toSet(),
        )
    }

    fun evaluate(rawDomain: String): Decision {
        val normalized = normalizeDomain(rawDomain)
            ?: return Decision(
                domain = rawDomain,
                threatClass = ThreatClass.UNKNOWN,
                source = RuleSource.DEFAULT_UNKNOWN,
                reason = "Invalid domain format; not automatically flagged as malicious.",
            )

        val current = snapshot
        val onWhitelist = matchesExactOrParent(normalized, current.userWhitelist)

        // 1. Confirmed global threat intelligence ALWAYS overrides allowlist
        if (matchesExactOrParent(normalized, current.maliciousDomains)) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.MALICIOUS,
                source = RuleSource.GLOBAL_MALWARE_DB,
                reason = if (onWhitelist) {
                    "Confirmed malware domain. Allowlist entry overridden for safety."
                } else {
                    "Matched confirmed malicious domain intelligence."
                },
                whitelistOverriddenByThreatDb = onWhitelist,
            )
        }

        if (matchesExactOrParent(normalized, current.phishingDomains)) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.MALICIOUS,
                source = RuleSource.GLOBAL_PHISHING_DB,
                reason = if (onWhitelist) {
                    "Confirmed phishing domain. Allowlist entry overridden for safety."
                } else {
                    "Matched confirmed phishing domain intelligence."
                },
                whitelistOverriddenByThreatDb = onWhitelist,
            )
        }

        // 2. User custom blacklist
        if (matchesExactOrParent(normalized, current.userBlacklist)) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.MALICIOUS,
                source = RuleSource.USER_BLACKLIST,
                reason = "Blocked by your custom blacklist rule.",
            )
        }

        // 3. User custom whitelist
        if (onWhitelist) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.SAFE,
                source = RuleSource.USER_WHITELIST,
                reason = "Trusted by your custom whitelist rule.",
            )
        }

        // 4. Suspicious database or upgraded heuristics
        if (matchesExactOrParent(normalized, current.suspiciousDomains)) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.SUSPICIOUS,
                source = RuleSource.GLOBAL_SUSPICIOUS_DB,
                reason = "Flagged in suspicious domain reputation database.",
            )
        }

        detectHeuristic(normalized)?.let { reason ->
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.SUSPICIOUS,
                source = RuleSource.HEURISTIC_PHISHING,
                reason = reason,
            )
        }

        // 5. Verified safe DB
        if (matchesExactOrParent(normalized, current.safeDomains)) {
            return Decision(
                domain = normalized,
                threatClass = ThreatClass.SAFE,
                source = RuleSource.KNOWN_SAFE_DB,
                reason = "Matched verified safe domain.",
            )
        }

        // 6. Unknown default
        return Decision(
            domain = normalized,
            threatClass = ThreatClass.UNKNOWN,
            source = RuleSource.DEFAULT_UNKNOWN,
            reason = "No threat intelligence match; exercise normal caution.",
        )
    }

    private fun matchesExactOrParent(domain: String, set: Set<String>): Boolean {
        if (set.isEmpty()) return false
        if (set.contains(domain)) return true
        var idx = domain.indexOf('.')
        while (idx != -1 && idx + 1 < domain.length) {
            val parent = domain.substring(idx + 1)
            if (set.contains(parent)) return true
            idx = domain.indexOf('.', idx + 1)
        }
        return false
    }

    private fun detectHeuristic(domain: String): String? {
        if (domain.contains("xn--")) {
            return "Punycode/homoglyph domain detected (possible brand spoofing)."
        }
        if (OFFICIAL_SAFE_SUFFIXES.any { domain == it || domain.endsWith(".$it") }) {
            return null
        }

        val labels = domain.split('.')
        val tld = labels.lastOrNull().orEmpty()
        val hostPart = labels.dropLast(1).joinToString(".")
        val deLeeted = hostPart
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('4', 'a')
            .replace('5', 's')
            .replace('7', 't')

        if (labels.size >= 5) {
            return "Excessive subdomain nesting (${labels.size} levels)."
        }
        if (domain.count { it == '-' } >= 4) {
            return "Multiple hyphens typical of phishing URLs."
        }
        if (URL_SHORTENERS.contains(domain)) {
            return "URL shortener hides the real destination domain."
        }
        if (SUSPICIOUS_FREE_HOSTS.any { domain.endsWith(".$it") }) {
            val hasLure = LURE_KEYWORDS.any { hostPart.contains(it) }
            val hasBrand = BD_BRAND_KEYWORDS.any { deLeeted.contains(it) }
            if (hasLure || hasBrand) {
                return "Brand or credential lure hosted on disposable subdomain service."
            }
        }

        val hasExactBrand = BD_BRAND_KEYWORDS.any { hostPart.contains(it) }
        val hasLookalikeBrand = !hasExactBrand && BD_BRAND_KEYWORDS.any { deLeeted.contains(it) }
        val hasLure = LURE_KEYWORDS.any { hostPart.contains(it) }

        if (hasLookalikeBrand) {
            return "Lookalike character substitution detected mimicking a trusted brand."
        }
        if (hasExactBrand && hasLure) {
            return "Possible Bangladesh banking, utility, or courier impersonation domain."
        }
        if (hasExactBrand && tld in HIGH_ABUSE_TLDS) {
            return "Trusted brand keyword paired with high-risk TLD .$tld."
        }
        if (tld in HIGH_ABUSE_TLDS && hasLure) {
            return "Credential lure keyword paired with high-risk TLD .$tld."
        }
        return null
    }

    companion object {
        private const val MAX_DOMAIN_LENGTH = 253
        private const val MAX_LABEL_LENGTH = 63

        private val OFFICIAL_SAFE_SUFFIXES = listOf(
            "bkash.com",
            "nagad.com.bd",
            "dutchbanglabank.com",
            "sonalibank.com.bd",
            "bracbank.com",
            "islamibankbd.com",
            "sslcommerz.com",
            "pathao.com",
            "desco.org.bd",
            "gov.bd",
            "google.com",
            "facebook.com",
            "whatsapp.com",
        )

        private val BD_BRAND_KEYWORDS = listOf(
            "bkash", "nagad", "dbbl", "dutchbangla", "rocket", "upay",
            "sonalibank", "bracbank", "islamibank", "sslcommerz",
            "pathao", "sundarban", "redx", "desco", "wasa", "dpdc", "nidw", "bdpolice",
        )

        private val LURE_KEYWORDS = listOf(
            "login", "signin", "verify", "update", "secure", "kyc", "otp",
            "pin", "bonus", "claim", "reward", "lottery", "suspend", "blocked",
            "gift", "parcel", "refund", "fine", "duebill", "unlock", "cashback",
        )

        private val HIGH_ABUSE_TLDS = setOf(
            "zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga",
            "buzz", "monster", "rest", "sbs", "cfd", "icu",
        )

        private val URL_SHORTENERS = setOf(
            "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd",
            "shorturl.at", "t.me", "wa.me", "rebrand.ly", "tiny.cc",
        )

        private val SUSPICIOUS_FREE_HOSTS = setOf(
            "pages.dev", "vercel.app", "netlify.app", "web.app", "blogspot.com", "duckdns.org",
        )

        fun normalizeDomain(input: String): String? {
            val trimmed = input.trim().trimEnd('.')
            if (trimmed.isEmpty()) return null
            val ascii = try {
                IDN.toASCII(trimmed, IDN.ALLOW_UNASSIGNED)
            } catch (_: IllegalArgumentException) {
                return null
            }.lowercase(Locale.ROOT).trimEnd('.')

            if (ascii.isEmpty() || ascii.length > MAX_DOMAIN_LENGTH) return null
            val labels = ascii.split('.')
            if (labels.size < 2) return null
            if (labels.any { it.isEmpty() || it.length > MAX_LABEL_LENGTH }) return null
            if (labels.any { label ->
                    label.startsWith('-') || label.endsWith('-') ||
                        !label.all { ch -> ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '_' }
                }
            ) {
                return null
            }
            return ascii
        }
    }
}
