package com.example.security

import java.net.URI
import java.util.Locale

/**
 * On-device URL Phishing & Threat Scanner + text URL extractor.
 * Works 100% locally without any VPN tunnel or HTTPS interception.
 */
class UrlPhishingScanner(
    private val threatEngine: DomainThreatEngine,
) {

    data class ScanResult(
        val input: String,
        val normalizedDomain: String?,
        val threatClass: DomainThreatEngine.ThreatClass,
        val riskScore: Int,
        val summary: String,
        val findings: List<Finding>,
        val isHttps: Boolean,
        val scannedAtMs: Long = System.currentTimeMillis(),
    )

    data class Finding(
        val title: String,
        val detail: String,
        val severity: Severity,
    )

    enum class Severity {
        SAFE,
        INFO,
        WARNING,
        CRITICAL,
    }

    /**
     * Extracts URLs and bare phishing-style domains from arbitrary SMS or app metadata strings.
     */
    fun extractUrlsFromText(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val found = linkedSetOf<String>()
        URL_SCHEME_REGEX.findAll(text).forEach { match ->
            found.add(cleanTrailingPunctuation(match.value))
        }
        BARE_DOMAIN_REGEX.findAll(text).forEach { match ->
            val candidate = cleanTrailingPunctuation(match.value)
            val alreadyCovered = found.any { it.contains(candidate, ignoreCase = true) }
            if (!alreadyCovered && !candidate.endsWith(".png", true) && !candidate.endsWith(".jpg", true)) {
                found.add(candidate)
            }
        }
        return found.toList()
    }

    fun scan(rawInput: String): ScanResult {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) {
            return ScanResult(
                input = rawInput,
                normalizedDomain = null,
                threatClass = DomainThreatEngine.ThreatClass.UNKNOWN,
                riskScore = 0,
                summary = "Enter a URL or domain to inspect.",
                findings = emptyList(),
                isHttps = false,
            )
        }

        val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        val isHttps = withScheme.lowercase(Locale.ROOT).startsWith("https://")
        val isHttp = withScheme.lowercase(Locale.ROOT).startsWith("http://")

        val uri = runCatching { URI(withScheme) }.getOrNull()
        val rawHost = uri?.host
            ?: trimmed.substringBefore('/').substringBefore('?').substringBefore(':').trim()
        val fullPath = uri?.rawPath.orEmpty() + uri?.rawQuery?.let { "?$it" }.orEmpty()
        val normalizedDomain = DomainThreatEngine.normalizeDomain(rawHost)

        val findings = mutableListOf<Finding>()
        var score = 0

        if (isHttp) {
            findings += Finding(
                title = "Unencrypted HTTP Link",
                detail = "Credentials sent over plain HTTP can be intercepted.",
                severity = Severity.WARNING,
            )
            score += 20
        }

        if (IPV4_REGEX.matches(rawHost)) {
            findings += Finding(
                title = "Bare IP Address Host",
                detail = "Phishing pages frequently use raw IP addresses instead of verified domains.",
                severity = Severity.WARNING,
            )
            score += 40
        }

        val authorityPart = withScheme.substringAfter("://").substringBefore('/').substringBefore('?')
        if (authorityPart.contains('@')) {
            findings += Finding(
                title = "URL '@' Obfuscation",
                detail = "Text before '@' hides the true destination server.",
                severity = Severity.CRITICAL,
            )
            score += 45
        }

        val pathLower = fullPath.lowercase(Locale.ROOT)
        if (CREDENTIAL_PATH_WORDS.any { pathLower.contains(it) }) {
            findings += Finding(
                title = "Credential / OTP Keyword in URL",
                detail = "Path mentions login, OTP, PIN, KYC, or verification.",
                severity = Severity.WARNING,
            )
            score += 20
        }

        if (fullPath.lowercase(Locale.ROOT).endsWith(".apk")) {
            findings += Finding(
                title = "Direct APK Download Link",
                detail = "Downloading APKs from links is a primary malware distribution vector.",
                severity = Severity.CRITICAL,
            )
            score += 50
        }

        val decision = normalizedDomain?.let { threatEngine.evaluate(it) }
        when (decision?.threatClass) {
            DomainThreatEngine.ThreatClass.MALICIOUS -> {
                findings.add(
                    0,
                    Finding(
                        title = "Blocked Threat Match",
                        detail = decision.reason,
                        severity = Severity.CRITICAL,
                    ),
                )
                score = maxOf(score, 95)
            }
            DomainThreatEngine.ThreatClass.SUSPICIOUS -> {
                findings.add(
                    0,
                    Finding(
                        title = "Suspicious Domain Signal",
                        detail = decision.reason,
                        severity = Severity.WARNING,
                    ),
                )
                score = maxOf(score, 60)
            }
            DomainThreatEngine.ThreatClass.SAFE -> {
                findings.add(
                    0,
                    Finding(
                        title = "Verified Safe / Allowlisted",
                        detail = decision.reason,
                        severity = Severity.SAFE,
                    ),
                )
            }
            DomainThreatEngine.ThreatClass.UNKNOWN, null -> {
                findings += Finding(
                    title = "Not in Local Threat Database",
                    detail = "Unknown domains are not automatically flagged as malicious.",
                    severity = Severity.INFO,
                )
            }
        }

        val clamped = score.coerceIn(0, 100)
        val finalClass = when {
            decision?.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS || clamped >= 75 ->
                DomainThreatEngine.ThreatClass.MALICIOUS
            decision?.threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS || clamped >= 35 ->
                DomainThreatEngine.ThreatClass.SUSPICIOUS
            decision?.threatClass == DomainThreatEngine.ThreatClass.SAFE ->
                DomainThreatEngine.ThreatClass.SAFE
            else -> DomainThreatEngine.ThreatClass.UNKNOWN
        }

        val summary = when (finalClass) {
            DomainThreatEngine.ThreatClass.MALICIOUS -> "High phishing/malware risk — do not open."
            DomainThreatEngine.ThreatClass.SUSPICIOUS -> "Suspicious link — verify sender and official site."
            DomainThreatEngine.ThreatClass.SAFE -> "Domain appears safe based on local checks."
            DomainThreatEngine.ThreatClass.UNKNOWN -> "No known threat match. Proceed carefully."
        }

        return ScanResult(
            input = trimmed,
            normalizedDomain = normalizedDomain,
            threatClass = finalClass,
            riskScore = clamped,
            summary = summary,
            findings = findings,
            isHttps = isHttps,
        )
    }

    private fun cleanTrailingPunctuation(raw: String): String {
        return raw.trimEnd('.', ',', ';', ':', ')', ']', '}', '"', '\'', '!', '?')
    }

    companion object {
        private val IPV4_REGEX = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$")
        private val URL_SCHEME_REGEX = Regex("""(?i)\bhttps?://[^\s<>"{}|\\^`\[\]]+""")
        private val BARE_DOMAIN_REGEX = Regex(
            """(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com\.bd|gov\.bd|org\.bd|com|net|org|bd|info|xyz|top|click|zip|mov|ly|co|me|cc|tk|ml|ga|gq|cf|buzz|apk|app|site|online|vip)(?:/[^\s<>"{}|\\^`\[\]]*)?"""
        )
        private val CREDENTIAL_PATH_WORDS = listOf(
            "login", "signin", "verify", "otp", "kyc", "password", "pin", "update-account", "claim", "reward",
        )
    }
}
