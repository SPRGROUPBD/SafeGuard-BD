package com.example.audit

import com.example.data.local.ScanSessionEntity
import com.example.data.local.VulnerabilityFindingEntity

enum class AuditSeverity(val weight: Int, val labelEn: String, val labelBn: String) {
    CRITICAL(28, "Critical", "গুরুতর"),
    HIGH(16, "High", "উচ্চ"),
    MEDIUM(8, "Medium", "মাঝারি"),
    LOW(3, "Low", "নিম্ন"),
    INFORMATIONAL(0, "Informational", "তথ্যমূলক");

    companion object {
        fun fromString(raw: String): AuditSeverity {
            return entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: INFORMATIONAL
        }
    }
}

enum class AuditScanType(val labelEn: String, val labelBn: String) {
    APK_FILE("Android APK", "অ্যান্ড্রয়েড APK"),
    SOURCE_CODE("Source Code", "সোর্স কোড"),
    WEBSITE_API("Website & API", "ওয়েবসাইট ও API"),
    FIREBASE_RULES("Firebase Rules", "ফায়ারবেস রুলস");

    companion object {
        fun fromString(raw: String): AuditScanType {
            return entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: SOURCE_CODE
        }
    }
}

enum class SourceLanguage(val displayName: String, val extensions: Set<String>) {
    AUTO("Auto Detect", emptySet()),
    JAVA("Java", setOf("java")),
    KOTLIN("Kotlin", setOf("kt", "kts")),
    JAVASCRIPT("JavaScript", setOf("js", "mjs", "cjs", "jsx")),
    TYPESCRIPT("TypeScript", setOf("ts", "tsx")),
    PYTHON("Python", setOf("py")),
    PHP("PHP", setOf("php", "phtml")),
    CSHARP("C#", setOf("cs")),
    HTML("HTML", setOf("html", "htm")),
    SQL("SQL", setOf("sql")),
}

data class AuditFindingDraft(
    val ruleId: String,
    val titleEn: String,
    val titleBn: String,
    val descriptionEn: String,
    val descriptionBn: String,
    val severity: AuditSeverity,
    val affectedFile: String,
    val location: String,
    val evidence: String,
    val impactEn: String,
    val impactBn: String,
    val confidenceScore: Int,
    val confirmed: Boolean,
    val falsePositiveNoteEn: String,
    val falsePositiveNoteBn: String,
    val owaspCategory: String,
    val cweId: String,
    val remediationEn: String,
    val remediationBn: String,
    val secureCodeExample: String,
) {
    fun dedupeKey(): String = "$ruleId|${affectedFile.lowercase()}|${location.lowercase()}"

    fun toEntity(scanId: Long): VulnerabilityFindingEntity = VulnerabilityFindingEntity(
        scanId = scanId,
        ruleId = ruleId,
        titleEn = titleEn,
        titleBn = titleBn,
        descriptionEn = descriptionEn,
        descriptionBn = descriptionBn,
        severity = severity.name,
        affectedFile = affectedFile,
        location = location,
        evidence = evidence.take(400),
        impactEn = impactEn,
        impactBn = impactBn,
        confidenceScore = confidenceScore.coerceIn(0, 100),
        confirmed = confirmed,
        falsePositiveNoteEn = falsePositiveNoteEn,
        falsePositiveNoteBn = falsePositiveNoteBn,
        owaspCategory = owaspCategory,
        cweId = cweId,
        remediationEn = remediationEn,
        remediationBn = remediationBn,
        secureCodeExample = secureCodeExample,
    )
}

data class AuditAnalysisOutput(
    val scanType: AuditScanType,
    val targetName: String,
    val targetDetail: String,
    val findings: List<AuditFindingDraft>,
    val engineVersion: String,
    val startedAtMs: Long,
    val completedAtMs: Long,
)

object AuditScoring {
    const val DISCLAIMER_EN =
        "No automated scan can guarantee 100% security. Always combine static/passive findings with authorized manual security review."
    const val DISCLAIMER_BN =
        "কোনো অটোমেটেড স্ক্যান ১০০% নিরাপত্তা নিশ্চিত করে না। স্ট্যাটিক/প্যাসিভ ফলাফলের পাশাপাশি অনুমোদিত ম্যানুয়াল রিভিউ করুন।"

    fun deduplicate(drafts: List<AuditFindingDraft>): List<AuditFindingDraft> {
        val seen = linkedMapOf<String, AuditFindingDraft>()
        for (draft in drafts) {
            val key = draft.dedupeKey()
            val existing = seen[key]
            if (existing == null || draft.confidenceScore > existing.confidenceScore) {
                seen[key] = draft
            }
        }
        return seen.values.sortedWith(
            compareBy<AuditFindingDraft> { it.severity.ordinal }
                .thenByDescending { it.confidenceScore },
        )
    }

    fun computeSecurityScore(findings: List<AuditFindingDraft>): Int {
        if (findings.isEmpty()) return 100
        val penalty = findings.sumOf { finding ->
            val factor = if (finding.confirmed) 1.0 else 0.7
            (finding.severity.weight * factor).toInt()
        }
        return (100 - penalty).coerceIn(5, 100)
    }

    fun buildSessionEntity(
        output: AuditAnalysisOutput,
        previousFindings: List<VulnerabilityFindingEntity> = emptyList(),
        previousScanId: Long? = null,
    ): ScanSessionEntity {
        val deduped = deduplicate(output.findings)
        val critical = deduped.count { it.severity == AuditSeverity.CRITICAL }
        val high = deduped.count { it.severity == AuditSeverity.HIGH }
        val medium = deduped.count { it.severity == AuditSeverity.MEDIUM }
        val low = deduped.count { it.severity == AuditSeverity.LOW }
        val info = deduped.count { it.severity == AuditSeverity.INFORMATIONAL }
        val score = computeSecurityScore(deduped)

        val currentKeys = deduped.map { it.dedupeKey() }.toSet()
        val fixedCount = previousFindings.count { prev ->
            "${prev.ruleId}|${prev.affectedFile.lowercase()}|${prev.location.lowercase()}" !in currentKeys
        }

        val summaryEn = when {
            deduped.isEmpty() ->
                "No known patterns matched in this ${output.scanType.labelEn} check. $DISCLAIMER_EN"
            critical > 0 || high > 0 ->
                "Detected ${deduped.size} finding(s) ($critical Critical, $high High, $medium Medium). Prioritize remediation before release. $DISCLAIMER_EN"
            else ->
                "Detected ${deduped.size} lower-severity finding(s) ($medium Medium, $low Low, $info Info). Review hardening suggestions. $DISCLAIMER_EN"
        }

        val summaryBn = when {
            deduped.isEmpty() ->
                "এই ${output.scanType.labelBn} স্ক্যানে কোনো পরিচিত ঝুঁকিপূর্ণ প্যাটার্ন পাওয়া যায়নি। $DISCLAIMER_BN"
            critical > 0 || high > 0 ->
                "মোট ${deduped.size}টি ঝুঁকি পাওয়া গেছে ($critical গুরুতর, $high উচ্চ, $medium মাঝারি)। প্রকাশের আগে সমাধান করুন। $DISCLAIMER_BN"
            else ->
                "মোট ${deduped.size}টি মাঝারি/নিম্ন ঝুঁকি পাওয়া গেছে ($medium মাঝারি, $low নিম্ন, $info তথ্যমূলক)। হার্ডেনিং পরামর্শগুলো দেখুন। $DISCLAIMER_BN"
        }

        return ScanSessionEntity(
            scanType = output.scanType.name,
            targetName = output.targetName,
            targetDetail = output.targetDetail,
            securityScore = score,
            totalFindings = deduped.size,
            criticalCount = critical,
            highCount = high,
            mediumCount = medium,
            lowCount = low,
            infoCount = info,
            engineVersion = output.engineVersion,
            previousScanId = previousScanId,
            fixedSincePrevious = fixedCount.coerceAtLeast(0),
            summaryEn = summaryEn,
            summaryBn = summaryBn,
            startedAtMs = output.startedAtMs,
            completedAtMs = output.completedAtMs,
        )
    }
}
