package com.example.audit

/**
 * Offline static analyzer for Firebase security rules:
 * - Cloud Firestore (`firestore.rules`)
 * - Realtime Database (`database.rules.json`)
 * - Firebase Cloud Storage (`storage.rules`)
 */
class FirebaseRulesAnalyzer {

    fun analyzeRules(rulesText: String, fileName: String = "firestore.rules"): AuditAnalysisOutput {
        val startedAt = System.currentTimeMillis()
        val findings = mutableListOf<AuditFindingDraft>()
        val lines = rulesText.lines()
        val isRtdbJson = rulesText.trimStart().startsWith("{") || fileName.endsWith(".json", true)
        val isStorage = rulesText.contains("firebase.storage") || fileName.contains("storage", true)

        lines.forEachIndexed { index, raw ->
            val lineNum = index + 1
            val trimmed = raw.trim()
            if (trimmed.startsWith("//") || trimmed.startsWith("/*")) return@forEachIndexed

            if (isRtdbJson) {
                // Realtime Database JSON rules
                if (Regex(""""\.read"\s*:\s*true""").containsMatchIn(raw)) {
                    findings += AuditFindingDraft(
                        ruleId = "FB_RTDB_PUBLIC_READ",
                        titleEn = "Realtime Database Public Read Enabled",
                        titleBn = "Realtime Database সবার জন্য পড়ার অনুমতি খোলা",
                        descriptionEn = "\".read\": true exposes all records under this path to any unauthenticated internet user.",
                        descriptionBn = "\".read\": true থাকলে যেকোনো ব্যক্তি লগইন ছাড়াই এই ডেটা পড়তে পারবে।",
                        severity = AuditSeverity.CRITICAL,
                        affectedFile = fileName,
                        location = "Line $lineNum",
                        evidence = trimmed.take(200),
                        impactEn = "Complete data breach of exposed database nodes.",
                        impactBn = "ডেটাবেসের ব্যক্তিগত তথ্য সম্পূর্ণ ফাঁস হওয়ার ঝুঁকি।",
                        confidenceScore = 100,
                        confirmed = true,
                        falsePositiveNoteEn = "Acceptable only for intentionally public read-only catalog data.",
                        falsePositiveNoteBn = "শুধুমাত্র সবার জন্য উন্মুক্ত পাবলিক ক্যাটালগে ব্যবহারযোগ্য।",
                        owaspCategory = "OWASP MASVS-AUTH / A01",
                        cweId = "CWE-284",
                        remediationEn = "Require auth != null and scope reads to auth.uid ownership.",
                        remediationBn = "auth != null এবং auth.uid ভিত্তিক মালিকানা যাচাই যোগ করুন।",
                        secureCodeExample = "\"users\": { \"\$uid\": { \".read\": \"auth != null && auth.uid == \$uid\" } }",
                    )
                }
                if (Regex(""""\.write"\s*:\s*true""").containsMatchIn(raw)) {
                    findings += AuditFindingDraft(
                        ruleId = "FB_RTDB_PUBLIC_WRITE",
                        titleEn = "Realtime Database Public Write Enabled",
                        titleBn = "Realtime Database সবার জন্য লেখার অনুমতি খোলা",
                        descriptionEn = "\".write\": true allows anyone on the internet to overwrite or delete data.",
                        descriptionBn = "\".write\": true থাকলে যেকোনো ব্যক্তি ডেটা পরিবর্তন বা মুছে ফেলতে পারবে।",
                        severity = AuditSeverity.CRITICAL,
                        affectedFile = fileName,
                        location = "Line $lineNum",
                        evidence = trimmed.take(200),
                        impactEn = "Data tampering, wiping, malware link injection, or quota abuse.",
                        impactBn = "ডেটা মুছে ফেলা, ম্যালিশিয়াস লিংক ইনজেকশন বা অতিরিক্ত বিলিংয়ের ঝুঁকি।",
                        confidenceScore = 100,
                        confirmed = true,
                        falsePositiveNoteEn = "Never safe in production.",
                        falsePositiveNoteBn = "প্রোডাকশনে এটি কখনোই নিরাপদ নয়।",
                        owaspCategory = "OWASP MASVS-AUTH / A01",
                        cweId = "CWE-284",
                        remediationEn = "Restrict writes to authenticated owners and add .validate rules.",
                        remediationBn = "শুধু অনুমোদিত ব্যবহারকারীর জন্য .write সীমিত করুন ও .validate যোগ করুন।",
                        secureCodeExample = "\".write\": \"auth != null && auth.uid == \$uid\"",
                    )
                }
            } else {
                // Firestore / Storage rules DSL
                if (Regex("""allow\s+[a-z,\s]+:\s*if\s+true\b""").containsMatchIn(raw)) {
                    val isWrite = Regex("""allow\s+.*\b(write|create|update|delete)\b""").containsMatchIn(raw)
                    findings += AuditFindingDraft(
                        ruleId = if (isWrite) "FB_DSL_PUBLIC_WRITE" else "FB_DSL_PUBLIC_READ",
                        titleEn = if (isWrite) "Unrestricted Public Write Rule" else "Unrestricted Public Read Rule",
                        titleBn = if (isWrite) "উন্মুক্ত পাবলিক Write রুল" else "উন্মুক্ত পাবলিক Read রুল",
                        descriptionEn = "Rule evaluates unconditionally to `if true`, allowing access without authentication or ownership checks.",
                        descriptionBn = "রুলেই `if true` দেওয়া আছে, তাই কোনো লগইন বা যাচাই ছাড়াই অ্যাক্সেস পাওয়া যাবে।",
                        severity = AuditSeverity.CRITICAL,
                        affectedFile = fileName,
                        location = "Line $lineNum",
                        evidence = trimmed.take(200),
                        impactEn = "Unauthenticated data exfiltration, tampering, or storage abuse.",
                        impactBn = "লগইন ছাড়াই ডেটা চুরি, পরিবর্তন বা স্টোরেজ অপব্যবহারের ঝুঁকি।",
                        confidenceScore = 100,
                        confirmed = true,
                        falsePositiveNoteEn = "Public catalog read-only paths may be intentional; public writes are never safe.",
                        falsePositiveNoteBn = "পাবলিক ক্যাটালগের read ইচ্ছাকৃত হতে পারে; কিন্তু পাবলিক write নিরাপদ নয়।",
                        owaspCategory = "OWASP MASVS-AUTH / A01",
                        cweId = "CWE-862",
                        remediationEn = "Check request.auth != null and verify document ownership (request.auth.uid == userId).",
                        remediationBn = "request.auth != null এবং মালিকানা যাচাই (request.auth.uid == userId) যোগ করুন।",
                        secureCodeExample = "allow read, write: if request.auth != null && request.auth.uid == userId;",
                    )
                }

                if (Regex("""match\s+/\{document=\*\*\}""").containsMatchIn(raw) ||
                    Regex("""match\s+/\{allPaths=\*\*\}""").containsMatchIn(raw)
                ) {
                    findings += AuditFindingDraft(
                        ruleId = "FB_WILDCARD_MATCH",
                        titleEn = "Overly Broad Wildcard Rule Match",
                        titleBn = "অতিরিক্ত বিস্তৃত Wildcard ম্যাচ রুল",
                        descriptionEn = "Recursive wildcard (`**`) applies rules to every nested collection or storage path.",
                        descriptionBn = "রিকার্সিভ ওয়াইল্ডকার্ড (`**`) সব সাব-কালেকশন বা ফাইলে একই অনুমতি প্রযোজ্য করে।",
                        severity = AuditSeverity.MEDIUM,
                        affectedFile = fileName,
                        location = "Line $lineNum",
                        evidence = trimmed.take(200),
                        impactEn = "New collections added later may accidentally inherit overly permissive access.",
                        impactBn = "নতুন কালেকশন যোগ হলে ভুল করে অতিরিক্ত পারমিশন পেয়ে যেতে পারে।",
                        confidenceScore = 85,
                        confirmed = false,
                        falsePositiveNoteEn = "Fine only when paired with a default-deny rule (`if false`).",
                        falsePositiveNoteBn = "ডিফল্ট-ডিনাই (`if false`) হিসেবে ব্যবহার করলে নিরাপদ।",
                        owaspCategory = "OWASP ASVS V4.1",
                        cweId = "CWE-732",
                        remediationEn = "Define explicit rules per collection and default-deny everything else.",
                        remediationBn = "প্রতিটি কালেকশনের জন্য আলাদা রুল লিখুন ও বাকি সব default-deny রাখুন।",
                        secureCodeExample = "match /{document=**} { allow read, write: if false; }",
                    )
                }
            }
        }

        // Cross-file checks
        if (!isRtdbJson && rulesText.contains("allow ") && !rulesText.contains("request.auth")) {
            findings += AuditFindingDraft(
                ruleId = "FB_NO_AUTH_CHECK",
                titleEn = "No request.auth Check Found Anywhere",
                titleBn = "কোথাও request.auth যাচাই পাওয়া যায়নি",
                descriptionEn = "Rules file declares allow rules without referencing request.auth.",
                descriptionBn = "allow রুল থাকা সত্ত্বেও কোথাও request.auth চেক নেই।",
                severity = AuditSeverity.HIGH,
                affectedFile = fileName,
                location = "Global Rules",
                evidence = "Missing request.auth condition",
                impactEn = "All rules may be accessible without user identity verification.",
                impactBn = "ব্যবহারকারীর পরিচয় যাচাই ছাড়াই ডেটা অ্যাক্সেস হতে পারে।",
                confidenceScore = 88,
                confirmed = false,
                falsePositiveNoteEn = "Skip only if rules strictly deny all access (`if false`).",
                falsePositiveNoteBn = "যদি সব `if false` হয় তবে চিন্তার কারণ নেই।",
                owaspCategory = "OWASP ASVS V4.1",
                cweId = "CWE-306",
                remediationEn = "Gate reads/writes behind request.auth != null and user/role checks.",
                remediationBn = "request.auth != null এবং রোল/মালিকানা যাচাই যোগ করুন।",
                secureCodeExample = "allow read: if request.auth != null;",
            )
        }

        if (isStorage && !rulesText.contains("request.resource.size") && rulesText.contains("write")) {
            findings += AuditFindingDraft(
                ruleId = "FB_STORAGE_NO_SIZE_LIMIT",
                titleEn = "Storage Rules Missing File Size Validation",
                titleBn = "Storage রুলে ফাইলের সাইজ সীমা নেই",
                descriptionEn = "Uploads lack `request.resource.size` and `contentType` checks.",
                descriptionBn = "ফাইল আপলোডে সাইজ বা কনটেন্ট-টাইপ যাচাই নেই।",
                severity = AuditSeverity.MEDIUM,
                affectedFile = fileName,
                location = "Storage Upload Rule",
                evidence = "No request.resource.size constraint",
                impactEn = "Abusive large uploads can inflate billing or host unwanted files.",
                impactBn = "বড় ফাইল আপলোড করে স্টোরেজ বিলিং বাড়ানো বা অপব্যবহার সম্ভব।",
                confidenceScore = 82,
                confirmed = true,
                falsePositiveNoteEn = "Verify whether file validation is enforced by a backend signed-URL flow.",
                falsePositiveNoteBn = "সার্ভার সাইন্ড-URL ব্যবহার করলে ঝুঁকি কম।",
                owaspCategory = "OWASP ASVS V12.1",
                cweId = "CWE-434",
                remediationEn = "Restrict upload size and allowed MIME contentType inside storage.rules.",
                remediationBn = "storage.rules-এ ফাইল সাইজ ও contentType সীমিত করুন।",
                secureCodeExample = "allow write: if request.auth != null && request.resource.size < 5 * 1024 * 1024 && request.resource.contentType.matches('image/.*');",
            )
        }

        val kind = when {
            isRtdbJson -> "Realtime DB JSON"
            isStorage -> "Cloud Storage Rules"
            else -> "Cloud Firestore Rules"
        }

        return AuditAnalysisOutput(
            scanType = AuditScanType.FIREBASE_RULES,
            targetName = fileName.ifBlank { kind },
            targetDetail = "$kind · ${lines.size} line(s)",
            findings = AuditScoring.deduplicate(findings),
            engineVersion = ENGINE_VERSION,
            startedAtMs = startedAt,
            completedAtMs = System.currentTimeMillis(),
        )
    }

    companion object {
        const val ENGINE_VERSION = "firebase-rules-1.0"
    }
}
