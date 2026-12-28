package com.example.audit

import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ReportExporterRobolectricTest {

    @Test
    fun `json and html report exporters include brand OWASP CWE and disclaimer`() {
        val output = AuditAnalysisOutput(
            scanType = AuditScanType.SOURCE_CODE,
            targetName = "Login.kt",
            targetDetail = "Kotlin · 12 line(s)",
            findings = listOf(
                AuditFindingDraft(
                    ruleId = "SAST_SQLI",
                    titleEn = "Potential SQL Injection",
                    titleBn = "SQL ইনজেকশনের ঝুঁকি",
                    descriptionEn = "Dynamic query concat",
                    descriptionBn = "ডাইনামিক কুয়েরি",
                    severity = AuditSeverity.CRITICAL,
                    affectedFile = "Login.kt",
                    location = "Line 4",
                    evidence = "SELECT * FROM users WHERE email = + email",
                    impactEn = "Database exposure",
                    impactBn = "ডেটাবেস ফাঁস",
                    confidenceScore = 90,
                    confirmed = true,
                    falsePositiveNoteEn = "Verify input",
                    falsePositiveNoteBn = "ইনপুট যাচাই করুন",
                    owaspCategory = "OWASP ASVS V5.3",
                    cweId = "CWE-89",
                    remediationEn = "Use prepared statements",
                    remediationBn = "Prepared statement ব্যবহার করুন",
                    secureCodeExample = "db.rawQuery(\"... ?\", arrayOf(email))",
                ),
            ),
            engineVersion = "sast-regex-1.0",
            startedAtMs = 1000L,
            completedAtMs = 2000L,
        )
        val scan = AuditScoring.buildSessionEntity(output).copy(id = 7L)
        val findings = output.findings.map { it.toEntity(7L) }

        val json = ReportExporter.toJsonReport(scan, findings)
        assertTrue(json.contains("SPR IT ZONE"))
        assertTrue(json.contains("CWE-89"))
        assertTrue(json.contains("100% security"))

        val html = ReportExporter.toHtmlReport(scan, findings)
        assertTrue(html.contains("SPR IT ZONE"))
        assertTrue(html.contains("Potential SQL Injection"))
        assertTrue(html.contains("CWE-89"))
    }
}
