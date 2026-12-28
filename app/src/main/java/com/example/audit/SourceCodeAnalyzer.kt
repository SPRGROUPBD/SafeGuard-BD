package com.example.audit

import java.util.Locale

/**
 * Real line-by-line static source code analyzer supporting:
 * Java, Kotlin, JavaScript, TypeScript, Python, PHP, C#, HTML, and SQL.
 */
class SourceCodeAnalyzer {

    private data class CodeRule(
        val id: String,
        val languages: Set<SourceLanguage>, // empty = all
        val regex: Regex,
        val severity: AuditSeverity,
        val titleEn: String,
        val titleBn: String,
        val descriptionEn: String,
        val descriptionBn: String,
        val impactEn: String,
        val impactBn: String,
        val confidence: Int,
        val confirmed: Boolean,
        val fpNoteEn: String,
        val fpNoteBn: String,
        val owasp: String,
        val cwe: String,
        val fixEn: String,
        val fixBn: String,
        val secureExample: String,
    )

    fun analyzeCode(
        code: String,
        fileName: String,
        language: SourceLanguage = SourceLanguage.AUTO,
    ): AuditAnalysisOutput {
        val startedAt = System.currentTimeMillis()
        val detectedLang = if (language == SourceLanguage.AUTO) {
            detectLanguage(fileName, code)
        } else {
            language
        }

        val findings = mutableListOf<AuditFindingDraft>()
        val lines = code.lines()

        lines.forEachIndexed { index, rawLine ->
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || isPureComment(trimmed)) return@forEachIndexed
            val lineNum = index + 1

            for (rule in RULES) {
                if (rule.languages.isNotEmpty() && detectedLang !in rule.languages) continue
                if (rule.regex.containsMatchIn(rawLine)) {
                    findings += AuditFindingDraft(
                        ruleId = rule.id,
                        titleEn = rule.titleEn,
                        titleBn = rule.titleBn,
                        descriptionEn = rule.descriptionEn,
                        descriptionBn = rule.descriptionBn,
                        severity = rule.severity,
                        affectedFile = fileName.ifBlank { "snippet.${detectedLang.extensions.firstOrNull() ?: "txt"}" },
                        location = "Line $lineNum",
                        evidence = trimmed.take(220),
                        impactEn = rule.impactEn,
                        impactBn = rule.impactBn,
                        confidenceScore = rule.confidence,
                        confirmed = rule.confirmed,
                        falsePositiveNoteEn = rule.fpNoteEn,
                        falsePositiveNoteBn = rule.fpNoteBn,
                        owaspCategory = rule.owasp,
                        cweId = rule.cwe,
                        remediationEn = rule.fixEn,
                        remediationBn = rule.fixBn,
                        secureCodeExample = rule.secureExample,
                    )
                }
            }
        }

        return AuditAnalysisOutput(
            scanType = AuditScanType.SOURCE_CODE,
            targetName = fileName.ifBlank { "snippet (${detectedLang.displayName})" },
            targetDetail = "${detectedLang.displayName} · ${lines.size} line(s)",
            findings = AuditScoring.deduplicate(findings),
            engineVersion = ENGINE_VERSION,
            startedAtMs = startedAt,
            completedAtMs = System.currentTimeMillis(),
        )
    }

    private fun isPureComment(trimmed: String): Boolean {
        return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*") ||
            trimmed.startsWith("#") || trimmed.startsWith("--") || trimmed.startsWith("<!--")
    }

    private fun detectLanguage(fileName: String, code: String): SourceLanguage {
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        SourceLanguage.entries.firstOrNull { ext in it.extensions }?.let { return it }
        return when {
            code.contains("<?php") -> SourceLanguage.PHP
            code.contains("fun ") || code.contains("val ") -> SourceLanguage.KOTLIN
            code.contains("def ") || code.contains("import ") && code.contains(":") -> SourceLanguage.PYTHON
            code.contains("using System") || code.contains("namespace ") -> SourceLanguage.CSHARP
            code.contains("<html", true) || code.contains("<script", true) -> SourceLanguage.HTML
            code.contains("SELECT ", true) && code.contains("FROM ", true) -> SourceLanguage.SQL
            code.contains("const ") || code.contains("document.") -> SourceLanguage.JAVASCRIPT
            code.contains("public class ") -> SourceLanguage.JAVA
            else -> SourceLanguage.JAVASCRIPT
        }
    }

    companion object {
        const val ENGINE_VERSION = "sast-regex-1.0"

        private val RULES: List<CodeRule> = listOf(
            CodeRule(
                id = "SAST_SQLI",
                languages = setOf(
                    SourceLanguage.JAVA, SourceLanguage.KOTLIN, SourceLanguage.JAVASCRIPT,
                    SourceLanguage.TYPESCRIPT, SourceLanguage.PYTHON, SourceLanguage.PHP,
                    SourceLanguage.CSHARP, SourceLanguage.SQL,
                ),
                regex = Regex(
                    "(?i)(select\\s+.*\\s+from|insert\\s+into|update\\s+\\w+\\s+set|delete\\s+from).*(\\+\\s*\\w+|\\\$\\{|\\\$_(GET|POST|REQUEST)|%s|\\.format\\(|f[\"']select)",
                ),
                severity = AuditSeverity.CRITICAL,
                titleEn = "Potential SQL Injection",
                titleBn = "SQL ইনজেকশনের ঝুঁকি",
                descriptionEn = "User-controlled or dynamic data appears concatenated directly into a SQL query string.",
                descriptionBn = "ব্যবহারকারীর ইনপুট সরাসরি SQL কুয়েরির সাথে জোড়া দেওয়া হচ্ছে।",
                impactEn = "Unauthorized database read, modification, or deletion.",
                impactBn = "ডেটাবেসের গোপন তথ্য চুরি, পরিবর্তন বা মুছে ফেলার ঝুঁকি।",
                confidence = 88,
                confirmed = false,
                fpNoteEn = "Verify whether the concatenated value is a strictly allow-listed constant.",
                fpNoteBn = "ভ্যালুটি যদি স্থির allow-list থেকে আসে তবে ঝুঁকি কম।",
                owasp = "OWASP ASVS V5.3 / A03",
                cwe = "CWE-89",
                fixEn = "Use parameterized prepared statements or ORM bindings.",
                fixBn = "Prepared Statement বা প্যারামিটারাইজড কুয়েরি ব্যবহার করুন।",
                secureExample = "cursor.execute(\"SELECT id FROM users WHERE email = %s\", (email,))",
            ),
            CodeRule(
                id = "SAST_XSS_DOM",
                languages = setOf(SourceLanguage.JAVASCRIPT, SourceLanguage.TYPESCRIPT, SourceLanguage.HTML),
                regex = Regex("""(innerHTML\s*=|outerHTML\s*=|dangerouslySetInnerHTML|document\.write\()"""),
                severity = AuditSeverity.HIGH,
                titleEn = "Potential Cross-Site Scripting (XSS)",
                titleBn = "Cross-Site Scripting (XSS) ঝুঁকি",
                descriptionEn = "Direct HTML sink assignment can execute injected JavaScript if input is unsanitized.",
                descriptionBn = "স্যানিটাইজ ছাড়া সরাসরি HTML ইনজেক্ট করলে XSS আক্রমণ হতে পারে।",
                impactEn = "Session hijacking, token theft, or UI spoofing in user browsers.",
                impactBn = "ব্যবহারকারীর ব্রাউজারে সেশন বা টোকেন চুরি হতে পারে।",
                confidence = 84,
                confirmed = false,
                fpNoteEn = "Safe only if input is strictly sanitized with DOMPurify or static constants.",
                fpNoteBn = "শুধুমাত্র DOMPurify দিয়ে পরিষ্কার করলে বা স্থির টেক্সট হলে নিরাপদ।",
                owasp = "OWASP ASVS V5.3 / A03",
                cwe = "CWE-79",
                fixEn = "Use textContent or sanitize HTML strictly with DOMPurify.",
                fixBn = "textContent ব্যবহার করুন অথবা DOMPurify দিয়ে HTML স্যানিটাইজ করুন।",
                secureExample = "element.textContent = userDisplayName;",
            ),
            CodeRule(
                id = "SAST_XSS_PHP",
                languages = setOf(SourceLanguage.PHP),
                regex = Regex("echo\\s+.*\\\$_(GET|POST|REQUEST|COOKIE)\\["),
                severity = AuditSeverity.HIGH,
                titleEn = "Reflected XSS in PHP Output",
                titleBn = "PHP আউটপুটে XSS ঝুঁকি",
                descriptionEn = "Superglobal input echoed directly without HTML output encoding.",
                descriptionBn = "এনকোডিং ছাড়া সরাসরি GET/POST ইনপুট echo করা হচ্ছে।",
                impactEn = "Attackers can run arbitrary scripts inside victim browsers.",
                impactBn = "ভিকটিমের ব্রাউজারে অননুমোদিত স্ক্রিপ্ট চলতে পারে।",
                confidence = 92,
                confirmed = true,
                fpNoteEn = "Wrap all untrusted output in htmlspecialchars(..., ENT_QUOTES, 'UTF-8').",
                fpNoteBn = "সব আনট্রাস্টেড আউটপুট htmlspecialchars() দিয়ে এনকোড করুন।",
                owasp = "OWASP ASVS V5.3 / A03",
                cwe = "CWE-79",
                fixEn = "Escape output with htmlspecialchars before rendering.",
                fixBn = "আউটপুটের আগে htmlspecialchars ব্যবহার করুন।",
                secureExample = "echo htmlspecialchars(\$_GET['q'] ?? '', ENT_QUOTES, 'UTF-8');",
            ),
            CodeRule(
                id = "SAST_HARDCODED_SECRET",
                languages = emptySet(),
                regex = Regex("""(?i)(password|passwd|api_?key|secret_?key|access_?token|private_?key)\s*[:=]\s*["'][^"'\s]{6,}["']"""),
                severity = AuditSeverity.CRITICAL,
                titleEn = "Hardcoded Credential or API Secret",
                titleBn = "হার্ডকোডেড পাসওয়ার্ড বা API সিক্রেট",
                descriptionEn = "Sensitive credentials appear hardcoded in source code.",
                descriptionBn = "সোর্স কোডে সরাসরি পাসওয়ার্ড বা API সিক্রেট লেখা আছে।",
                impactEn = "Secrets in repositories leak to anyone with read access or decompiled artifacts.",
                impactBn = "কোড শেয়ার বা ডিকম্পাইল করলে সিক্রেট সহজেই ফাঁস হয়ে যায়।",
                confidence = 86,
                confirmed = false,
                fpNoteEn = "Exclude mock placeholders in test fixtures.",
                fpNoteBn = "টেস্ট ফাইলের ডামি মান হলে সেটি বাদ দিয়ে দেখুন।",
                owasp = "OWASP ASVS V2.10 / A07",
                cwe = "CWE-798",
                fixEn = "Move secrets to environment variables or a secret manager and rotate exposed values.",
                fixBn = "এনভায়রনমেন্ট ভ্যারিয়েবল বা সিক্রেট ম্যানেজার ব্যবহার করুন এবং পুরনো কী বদলে ফেলুন।",
                secureExample = "val apiKey = System.getenv(\"API_KEY\") ?: error(\"Missing API_KEY\")",
            ),
            CodeRule(
                id = "SAST_WEAK_CRYPTO",
                languages = emptySet(),
                regex = Regex("""(?i)(MessageDigest\.getInstance\(["'](MD5|SHA-?1)["']|hashlib\.(md5|sha1)\(|md5\(|sha1\(|AES/ECB|DES/|createHash\(["'](md5|sha1)["'])"""),
                severity = AuditSeverity.HIGH,
                titleEn = "Weak or Broken Cryptography",
                titleBn = "দুর্বল ক্রিপ্টোগ্রাফি অ্যালগরিদম",
                descriptionEn = "MD5, SHA-1, DES, or AES-ECB mode are vulnerable to collision or pattern attacks.",
                descriptionBn = "MD5, SHA-1, DES বা AES-ECB এখন নিরাপদ নয়।",
                impactEn = "Password hashes or encrypted payloads can be broken rapidly.",
                impactBn = "পাসওয়ার্ড হ্যাশ বা এনক্রিপ্টেড ডেটা ভেঙে ফেলা সহজ।",
                confidence = 90,
                confirmed = true,
                fpNoteEn = "Non-security checksums (e.g., cache keys) may tolerate MD5.",
                fpNoteBn = "নিরাপত্তাবিহীন ক্যাশ-কী হলে ঝুঁকি কম।",
                owasp = "OWASP ASVS V6.2 / A02",
                cwe = "CWE-327",
                fixEn = "Use Argon2id/bcrypt for passwords, SHA-256+ for digests, and AES-GCM for encryption.",
                fixBn = "পাসওয়ার্ডে Argon2id/bcrypt, হ্যাশে SHA-256+, এবং এনক্রিপশনে AES-GCM ব্যবহার করুন।",
                secureExample = "val cipher = Cipher.getInstance(\"AES/GCM/NoPadding\")",
            ),
            CodeRule(
                id = "SAST_UNSAFE_DESERIALIZATION",
                languages = setOf(SourceLanguage.JAVA, SourceLanguage.KOTLIN, SourceLanguage.PYTHON, SourceLanguage.PHP, SourceLanguage.CSHARP),
                regex = Regex("""(ObjectInputStream|pickle\.loads?\(|yaml\.load\([^,)]*\)|unserialize\(|BinaryFormatter)"""),
                severity = AuditSeverity.CRITICAL,
                titleEn = "Unsafe Deserialization",
                titleBn = "অনিরাপদ ডিসিরিয়ালাইজেশন",
                descriptionEn = "Deserializing untrusted objects can trigger arbitrary code execution (RCE).",
                descriptionBn = "আনট্রাস্টেড অবজেক্ট ডিসিরিয়ালাইজ করলে রিমোট কোড এক্সিকিউশনের ঝুঁকি থাকে।",
                impactEn = "Full server or app takeover if attacker controls input bytes.",
                impactBn = "সার্ভার বা অ্যাপের সম্পূর্ণ নিয়ন্ত্রণ চলে যেতে পারে।",
                confidence = 87,
                confirmed = false,
                fpNoteEn = "Ensure yaml.safe_load() or strict JSON schema validation is used instead.",
                fpNoteBn = "yaml.safe_load() বা কঠোর JSON স্কিমা ব্যবহার করুন।",
                owasp = "OWASP ASVS V5.5 / A08",
                cwe = "CWE-502",
                fixEn = "Use safe data formats like JSON with strict schema validation.",
                fixBn = "JSON ও কঠোর স্কিমা ভ্যালিডেশন ব্যবহার করুন।",
                secureExample = "data = yaml.safe_load(raw_yaml)",
            ),
            CodeRule(
                id = "SAST_PATH_TRAVERSAL",
                languages = emptySet(),
                regex = Regex("""(\.\./|\.\.\\|new\s+File\(.*(req\.|request\.|params|args)|open\(.*(req\.|request\.))"""),
                severity = AuditSeverity.HIGH,
                titleEn = "Potential Path Traversal",
                titleBn = "পাথ ট্র্যাভার্সাল ঝুঁকি",
                descriptionEn = "Dynamic path construction may allow accessing files outside the intended directory.",
                descriptionBn = "ফাইল পাথে ইউজার ইনপুট যাচাই না করলে অনুমোদনের বাইরের ফাইল পড়া যেতে পারে।",
                impactEn = "Reading or overwriting sensitive server/app configuration files.",
                impactBn = "সার্ভার বা অ্যাপের গোপন ফাইল পড়া বা পরিবর্তন হওয়ার ঝুঁকি।",
                confidence = 75,
                confirmed = false,
                fpNoteEn = "Safe only if canonical path prefix is explicitly validated against a root dir.",
                fpNoteBn = "canonical path চেক থাকলে এটি নিরাপদ।",
                owasp = "OWASP ASVS V12.3 / A01",
                cwe = "CWE-22",
                fixEn = "Resolve canonical path and verify it starts with the allowed base directory.",
                fixBn = "canonical path যাচাই করে নিশ্চিত করুন সেটি অনুমোদিত ডিরেক্টরির ভেতরেই আছে।",
                secureExample = "val target = baseDir.resolve(name).normalize()\nrequire(target.startsWith(baseDir))",
            ),
            CodeRule(
                id = "SAST_JWT_UNVERIFIED",
                languages = setOf(SourceLanguage.PYTHON, SourceLanguage.JAVASCRIPT, SourceLanguage.TYPESCRIPT, SourceLanguage.JAVA, SourceLanguage.KOTLIN),
                regex = Regex("""(verify_signature["']?\s*[:=]\s*False|verify\s*=\s*False|jwt\.decode\()"""),
                severity = AuditSeverity.HIGH,
                titleEn = "Authentication / JWT Signature Verification Weakness",
                titleBn = "অথেনটিকেশন / JWT সিগনেচার যাচাইয়ের দুর্বলতা",
                descriptionEn = "Decoding JWT without verifying the cryptographic signature allows forged tokens.",
                descriptionBn = "সিগনেচার যাচাই ছাড়া JWT ডিকোড করলে জাল টোকেন ব্যবহার সম্ভব।",
                impactEn = "Authentication bypass and privilege escalation.",
                impactBn = "লগইন বাইপাস ও অননুমোদিত অ্যাক্সেস হতে পারে।",
                confidence = 80,
                confirmed = false,
                fpNoteEn = "Confirm signature verification and issuer/expiry validation are enabled.",
                fpNoteBn = "সিগনেচার, issuer ও expiry যাচাই চালু আছে কিনা নিশ্চিত করুন।",
                owasp = "OWASP ASVS V3.5 / A07",
                cwe = "CWE-347",
                fixEn = "Always verify JWT signature with a trusted key and check exp/iss/aud claims.",
                fixBn = "সর্বদা ট্রাস্টেড কী দিয়ে JWT সিগনেচার ও exp/iss/aud যাচাই করুন।",
                secureExample = "jwt.decode(token, PUBLIC_KEY, algorithms=[\"RS256\"], audience=\"safeguard-api\")",
            ),
            CodeRule(
                id = "SAST_WEBVIEW_JS_BRIDGE",
                languages = setOf(SourceLanguage.JAVA, SourceLanguage.KOTLIN),
                regex = Regex("""addJavascriptInterface\(|setAllowFileAccessFromFileURLs\(true\)|setAllowUniversalAccessFromFileURLs\(true\)"""),
                severity = AuditSeverity.HIGH,
                titleEn = "Insecure Android WebView Configuration",
                titleBn = "অনিরাপদ Android WebView কনফিগারেশন",
                descriptionEn = "JavaScript bridges or universal file access expose local files and native methods to web content.",
                descriptionBn = "JavaScript ব্রিজ বা ফাইল অ্যাক্সেস চালু থাকলে ওয়েব কনটেন্ট থেকে নেটিভ ডেটা ঝুঁকিতে পড়ে।",
                impactEn = "Local file theft or unauthorized native method calls via XSS.",
                impactBn = "লোকাল ফাইল চুরি বা XSS দিয়ে নেটিভ কোড কল হতে পারে।",
                confidence = 90,
                confirmed = true,
                fpNoteEn = "Acceptable only for strictly pinned, trusted local assets without external navigation.",
                fpNoteBn = "শুধুমাত্র ট্রাস্টেড লোকাল পেজে নিরাপদ।",
                owasp = "OWASP MASVS-PLATFORM / M8",
                cwe = "CWE-749",
                fixEn = "Disable file access and avoid addJavascriptInterface on untrusted URLs.",
                fixBn = "ফাইল অ্যাক্সেস বন্ধ রাখুন ও আনট্রাস্টেড URL-এ JS ব্রিজ ব্যবহার করবেন না।",
                secureExample = "webView.settings.allowFileAccess = false\nwebView.settings.allowContentAccess = false",
            ),
            CodeRule(
                id = "SAST_EVAL_EXEC",
                languages = setOf(SourceLanguage.JAVASCRIPT, SourceLanguage.TYPESCRIPT, SourceLanguage.PYTHON, SourceLanguage.PHP),
                regex = Regex("""\b(eval|exec|shell_exec|passthru|system)\s*\("""),
                severity = AuditSeverity.HIGH,
                titleEn = "Dynamic Code or Command Execution",
                titleBn = "ডাইনামিক কোড বা কমান্ড এক্সিকিউশন",
                descriptionEn = "Dynamic evaluation functions risk arbitrary code/command execution if given user input.",
                descriptionBn = "eval/exec/system ব্যবহারে ইউজার ইনপুট মিশলে কোড এক্সিকিউশন হতে পারে।",
                impactEn = "Remote command execution or sandbox escape.",
                impactBn = "রিমোট কমান্ড এক্সিকিউশনের মারাত্মক ঝুঁকি।",
                confidence = 82,
                confirmed = false,
                fpNoteEn = "Verify inputs are never user-supplied.",
                fpNoteBn = "ইনপুট কোনোভাবেই ব্যবহারকারীর কাছ থেকে আসে না তা নিশ্চিত করুন।",
                owasp = "OWASP ASVS V5.3 / A03",
                cwe = "CWE-94",
                fixEn = "Remove eval/shell calls and use safe parameterized APIs.",
                fixBn = "eval/shell বাদ দিয়ে নিরাপদ প্যারামিটারাইজড API ব্যবহার করুন।",
                secureExample = "subprocess.run([\"/usr/bin/echo\", safe_arg], shell=False, check=True)",
            ),
            CodeRule(
                id = "SAST_SENSITIVE_LOG",
                languages = emptySet(),
                regex = Regex("""(?i)(Log\.(d|i|v|w|e)|console\.log|print(ln)?)\s*\(.*(password|token|otp|pin|secret)"""),
                severity = AuditSeverity.MEDIUM,
                titleEn = "Sensitive Information Logged",
                titleBn = "লগে সংবেদনশীল তথ্য প্রকাশ",
                descriptionEn = "Passwords, OTPs, PINs, or tokens may be written to device or server logs.",
                descriptionBn = "পাসওয়ার্ড, OTP, PIN বা টোকেন লগে প্রিন্ট হওয়ার ঝুঁকি রয়েছে।",
                impactEn = "Credential exposure via logcat, crash reports, or log aggregation.",
                impactBn = "logcat বা সার্ভার লগ থেকে গোপন তথ্য ফাঁস হতে পারে।",
                confidence = 83,
                confirmed = false,
                fpNoteEn = "Ensure logged value is masked or strictly a boolean status.",
                fpNoteBn = "শুধুমাত্র মাস্ক করা বা বুলিয়ান মান লগ করলে নিরাপদ।",
                owasp = "OWASP MASVS-STORAGE / A09",
                cwe = "CWE-532",
                fixEn = "Remove sensitive values from logs and redact tokens in production.",
                fixBn = "লগ থেকে পাসওয়ার্ড/টোকেন বাদ দিন বা রিড্যাক্ট করুন।",
                secureExample = "Log.d(\"Auth\", \"Token refreshed successfully\")",
            ),
        )
    }
}
