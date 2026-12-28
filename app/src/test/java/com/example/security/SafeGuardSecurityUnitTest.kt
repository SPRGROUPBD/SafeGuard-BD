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

    @Test
    fun `sms sender blacklist spam feed and whitelist precedence work safely`() {
        val analyzer = SmsPhishingAnalyzer(UrlPhishingScanner(seededEngine())).apply {
            updateSenderRules(
                blacklistedSenders = setOf("+88017 0000-0001"),
                whitelistedSenders = setOf("bKash-Official", "+8801800000002"),
                knownSpamSenders = setOf("SPAM999"),
            )
        }

        val blacklisted = analyzer.analyze(
            sender = "+8801700000001",
            body = "Hello friend, how are you?",
        )
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, blacklisted.threatClass)
        assertEquals("BLACKLIST", blacklisted.matchedSenderRule)
        assertTrue(blacklisted.isSpam)
        assertTrue(blacklisted.shouldAlert)

        val spamFeed = analyzer.analyze(
            sender = "spam999",
            body = "Simple text from feed spammer.",
        )
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, spamFeed.threatClass)
        assertEquals("SPAM_FEED", spamFeed.matchedSenderRule)
        assertTrue(spamFeed.isSpam)

        val whitelistedClean = analyzer.analyze(
            sender = "bkash-official",
            body = "Your monthly statement is ready.",
        )
        assertEquals(DomainThreatEngine.ThreatClass.SAFE, whitelistedClean.threatClass)
        assertEquals("WHITELIST", whitelistedClean.matchedSenderRule)
        assertFalse(whitelistedClean.shouldAlert)

        // Confirmed phishing URL MUST override whitelist!
        val whitelistedWithPhishing = analyzer.analyze(
            sender = "+8801800000002",
            body = "Urgent update required: http://bkash-kyc-verify.safeguard.invalid/otp",
        )
        assertEquals(DomainThreatEngine.ThreatClass.MALICIOUS, whitelistedWithPhishing.threatClass)
        assertTrue(whitelistedWithPhishing.shouldAlert)
        assertTrue(whitelistedWithPhishing.reasons.any { it.contains("overridden", ignoreCase = true) })
    }

    @Test
    fun `sms analyzer flags spam promo lures like crypto betting telegram and parcel fee`() {
        val analyzer = SmsPhishingAnalyzer(UrlPhishingScanner(seededEngine()))

        val crypto = analyzer.analyze(
            sender = "+8801611000000",
            body = "Join our Telegram group to double your money with crypto profit! Claim bonus now: http://example.org/join",
        )
        assertTrue(crypto.isSpam)
        assertTrue(crypto.shouldAlert)

        val betting = analyzer.analyze(
            sender = "+8801511000000",
            body = "Play 1xbet casino and win jackpot bonus prize today!",
        )
        assertTrue(betting.isSpam)
        assertTrue(betting.riskScore >= 35)

        val parcel = analyzer.analyze(
            sender = "+8801311000000",
            body = "Your parcel held at airport. Pay customs fee immediately: http://example.net/pay",
        )
        assertTrue(parcel.isSpam)
        assertTrue(parcel.shouldAlert)
    }

    @Test
    fun `domain engine detects lookalike leetspeak and disposable free-host phishing`() {
        val engine = seededEngine()

        val leetBkash = engine.evaluate("bka5h-bonus.safeguard.invalid")
        assertEquals(DomainThreatEngine.ThreatClass.SUSPICIOUS, leetBkash.threatClass)
        assertEquals(DomainThreatEngine.RuleSource.HEURISTIC_PHISHING, leetBkash.source)
        assertTrue(leetBkash.reason.contains("Lookalike", ignoreCase = true))

        val leetNagad = engine.evaluate("n4gad-login.top")
        assertEquals(DomainThreatEngine.ThreatClass.SUSPICIOUS, leetNagad.threatClass)
        assertEquals(DomainThreatEngine.RuleSource.HEURISTIC_PHISHING, leetNagad.source)

        val freeHost = engine.evaluate("bkash-verify.pages.dev")
        assertEquals(DomainThreatEngine.ThreatClass.SUSPICIOUS, freeHost.threatClass)
        assertTrue(freeHost.reason.contains("disposable", ignoreCase = true))

        // Official domain stays SAFE
        assertEquals(DomainThreatEngine.ThreatClass.SAFE, engine.evaluate("bkash.com").threatClass)
    }

    @Test
    fun `oem compatibility helper detects major Bangladesh phone vendors`() {
        assertEquals(
            OemCompatibilityHelper.OemVendor.XIAOMI,
            OemCompatibilityHelper.detectVendor(manufacturer = "Xiaomi", brand = "Redmi"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.XIAOMI,
            OemCompatibilityHelper.detectVendor(manufacturer = "Xiaomi", brand = "POCO"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.OPPO,
            OemCompatibilityHelper.detectVendor(manufacturer = "OPPO", brand = "OPPO"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.VIVO,
            OemCompatibilityHelper.detectVendor(manufacturer = "vivo", brand = "iQOO"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.REALME,
            OemCompatibilityHelper.detectVendor(manufacturer = "realme", brand = "realme"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.SAMSUNG,
            OemCompatibilityHelper.detectVendor(manufacturer = "samsung", brand = "samsung"),
        )
        assertEquals(
            OemCompatibilityHelper.OemVendor.GENERIC,
            OemCompatibilityHelper.detectVendor(manufacturer = "UnknownOEM", brand = "Other"),
        )
    }

    @Test
    fun `sms receiver simulation scenarios match expected threat alerts`() {
        val analyzer = SmsPhishingAnalyzer(UrlPhishingScanner(seededEngine()))
        for (scenario in SmsSimulationScenarios.all) {
            val result = analyzer.analyze(scenario.sender, scenario.body)
            assertEquals(
                "Scenario ${scenario.id} alert mismatch",
                scenario.expectedMaliciousOrSuspicious,
                result.shouldAlert,
            )
            if (scenario.expectedMaliciousOrSuspicious) {
                assertTrue(
                    "Scenario ${scenario.id} should extract at least one URL",
                    result.extractedUrls.isNotEmpty(),
                )
            }
        }
    }
}
