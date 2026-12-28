package com.example.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeGuardSecurityUnitTest {

    private fun seededEngine(): DomainThreatEngine {
        return DomainThreatEngine().apply {
            updateRules(
                maliciousDomains = setOf("malware-test.safeguard.invalid"),
                phishingDomains = setOf("bkash-kyc-verify.safeguard.invalid", "nagad-otp-claim.safeguard.invalid"),
                suspiciousDomains = setOf("suspicious-test.safeguard.invalid"),
                safeDomains = setOf("example.com", "bkash.com", "nagad.com.bd"),
                userBlacklist = setOf("blocked-custom.example.org"),
                userWhitelist = setOf("malware-test.safeguard.invalid", "trusted-custom.example.org"),
            )
        }
    }

    @Test
    fun `confirmed threat cannot be bypassed by user whitelist`() {
        val engine = seededEngine()
        val decision = engine.evaluate("sub.malware-test.safeguard.invalid")
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, decision.threatClass)
        assertTrue(decision.whitelistOverriddenByThreatDb)

        val trusted = engine.evaluate("trusted-custom.example.org")
        assertEquals(DomainThreatEngine.ThreatClass.SAFE, trusted.threatClass)

        val blocked = engine.evaluate("blocked-custom.example.org")
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, blocked.threatClass)

        val unknown = engine.evaluate("random-unseen-site.example.net")
        assertEquals(DomainThreatEngine.ThreatClass.UNKNOWN, unknown.threatClass)
    }

    @Test
    fun `domain normalizer cleans valid domains and rejects invalid labels`() {
        assertEquals("example.com", DomainThreatEngine.normalizeDomain("  Example.COM. "))
        assertNull(DomainThreatEngine.normalizeDomain("localhost"))
        assertNull(DomainThreatEngine.normalizeDomain("-bad.com"))
    }

    @Test
    fun `url scanner extracts URLs and flags direct APK and obfuscation links`() {
        val scanner = UrlPhishingScanner(seededEngine())
        val urls = scanner.extractUrlsFromText(
            "Verify now at http://bkash-kyc-verify.safeguard.invalid/otp or download update.example.net/app.apk",
        )
        assertEquals(2, urls.size)

        val apkResult = scanner.scan("https://update.example.net/fakebank.apk")
        assertTrue(apkResult.riskScore >= 50)
        assertTrue(apkResult.findings.any { it.title.contains("APK", ignoreCase = true) })

        val atResult = scanner.scan("https://bkash.com@evil-host.xyz/login")
        assertTrue(atResult.findings.any { it.title.contains("@") })
    }

    @Test
    fun `sms analyzer detects Bengali and English financial phishing SMS`() {
        val analyzer = SmsPhishingAnalyzer(UrlPhishingScanner(seededEngine()))

        val banglaScam = analyzer.analyze(
            sender = "+8801711000000",
            body = "আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই পিন ও ওটিপি দিয়ে যাচাই করুন: http://bkash-kyc-verify.safeguard.invalid/otp",
        )
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, banglaScam.threatClass)
        assertTrue(banglaScam.shouldAlert)
        assertTrue(banglaScam.extractedUrls.isNotEmpty())

        val englishScam = analyzer.analyze(
            sender = "+8801900000000",
            body = "Urgent! Verify your Nagad PIN to claim bonus reward at http://nagad-otp-claim.safeguard.invalid",
        )
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, englishScam.threatClass)
        assertTrue(englishScam.riskScore >= 90)
    }

    @Test
    fun `sms analyzer keeps normal benign SMS safe`() {
        val analyzer = SmsPhishingAnalyzer(UrlPhishingScanner(seededEngine()))
        val normal = analyzer.analyze(
            sender = "Friend",
            body = "Ami basay eshechi, sokale kotha hobe.",
        )
        assertEquals(DomainThreatEngine.ThreatClass.SAFE, normal.threatClass)
        assertFalse(normal.shouldAlert)
        assertEquals(0, normal.riskScore)
    }
}
