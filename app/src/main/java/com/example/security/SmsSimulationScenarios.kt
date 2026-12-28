package com.example.security

/**
 * Safe, non-routable (.invalid / controlled test pattern) SMS scenarios used
 * exclusively by the in-app automated receiver simulation mode.
 */
data class SmsSimulationScenario(
    val id: String,
    val title: String,
    val sender: String,
    val body: String,
    val expectedMaliciousOrSuspicious: Boolean,
)

object SmsSimulationScenarios {
    val all: List<SmsSimulationScenario> = listOf(
        SmsSimulationScenario(
            id = "bkash_bn",
            title = "বাংলা bKash KYC",
            sender = "+8801711000901",
            body = "আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই পিন ও ওটিপি দিয়ে যাচাই করুন: http://bkash-kyc-verify.safeguard.invalid/otp",
            expectedMaliciousOrSuspicious = true,
        ),
        SmsSimulationScenario(
            id = "nagad_otp",
            title = "Nagad OTP Bonus",
            sender = "+8801911000902",
            body = "Urgent: verify your Nagad PIN to claim 5000tk bonus reward at http://nagad-otp-claim.safeguard.invalid",
            expectedMaliciousOrSuspicious = true,
        ),
        SmsSimulationScenario(
            id = "apk_drop",
            title = "Malicious APK Drop",
            sender = "+8801811000903",
            body = "Important bank security update required. Download app now: https://update.example.net/dbbl-security.apk",
            expectedMaliciousOrSuspicious = true,
        ),
        SmsSimulationScenario(
            id = "lookalike",
            title = "Lookalike Link",
            sender = "+8801611000904",
            body = "Claim your instant cashback bonus now: http://bka5h-bonus.top/login",
            expectedMaliciousOrSuspicious = true,
        ),
        SmsSimulationScenario(
            id = "benign_friend",
            title = "Safe Personal SMS",
            sender = "Friend",
            body = "Ami basay eshechi, sokale cha khete dekha hobe.",
            expectedMaliciousOrSuspicious = false,
        ),
    )
}
