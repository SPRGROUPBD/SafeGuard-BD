package com.example.audit

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditEnginesUnitTest {

    @Test
    fun `source code analyzer detects real vulnerabilities across languages`() {
        val analyzer = SourceCodeAnalyzer()

        val pythonVulns = analyzer.analyzeCode(
            code = """
                password = "supersecretpassword123"
                q = "SELECT * FROM users WHERE name = " + user_input
                data = pickle.loads(raw_bytes)
                h = hashlib.md5(token)
            """.trimIndent(),
            fileName = "app.py",
            language = SourceLanguage.PYTHON,
        )
        val ruleIds = pythonVulns.findings.map { it.ruleId }.toSet()
        assertTrue(ruleIds.contains("SAST_HARDCODED_SECRET"))
        assertTrue(ruleIds.contains("SAST_SQLI"))
        assertTrue(ruleIds.contains("SAST_UNSAFE_DESERIALIZATION"))
        assertTrue(ruleIds.contains("SAST_WEAK_CRYPTO"))

        val phpXss = analyzer.analyzeCode(
            code = "<?php\n  echo \$_GET['name'];\n?>",
            fileName = "index.php",
            language = SourceLanguage.PHP,
        )
        assertTrue(phpXss.findings.any { it.ruleId == "SAST_XSS_PHP" })

        val jsXss = analyzer.analyzeCode(
            code = "el.innerHTML = userInput;",
            fileName = "view.js",
            language = SourceLanguage.JAVASCRIPT,
        )
        assertTrue(jsXss.findings.any { it.ruleId == "SAST_XSS_DOM" })

        val ktWebView = analyzer.analyzeCode(
            code = "webView.addJavascriptInterface(bridge, \"Android\")\nLog.d(\"Auth\", \"userPassword=\$pwd\")",
            fileName = "Main.kt",
            language = SourceLanguage.KOTLIN,
        )
        assertTrue(ktWebView.findings.any { it.ruleId == "SAST_WEBVIEW_JS_BRIDGE" })
        assertTrue(ktWebView.findings.any { it.ruleId == "SAST_SENSITIVE_LOG" })
    }

    @Test
    fun `source code analyzer catches sql injection xss and insecure crypto across multiple languages`() {
        val analyzer = SourceCodeAnalyzer()

        val csharpSqli = analyzer.analyzeCode(
            code = "var cmd = new SqlCommand(\$\"SELECT * FROM users WHERE email = '{email}'\", conn);",
            fileName = "Repo.cs",
            language = SourceLanguage.CSHARP,
        )
        assertTrue(csharpSqli.findings.any { it.ruleId == "SAST_SQLI" && it.cweId == "CWE-89" })

        val jsTemplateSqli = analyzer.analyzeCode(
            code = "db.query(`DELETE FROM sessions WHERE id = \${sessionId}`);",
            fileName = "sessions.ts",
            language = SourceLanguage.TYPESCRIPT,
        )
        assertTrue(jsTemplateSqli.findings.any { it.ruleId == "SAST_SQLI" })

        val ktRawQuery = analyzer.analyzeCode(
            code = "db.rawQuery(\"SELECT * FROM notes WHERE title = '\" + title + \"'\", null)",
            fileName = "NotesDao.kt",
            language = SourceLanguage.KOTLIN,
        )
        assertTrue(ktRawQuery.findings.any { it.ruleId == "SAST_SQLI_API_SINK" })

        val phpSqliAndXss = analyzer.analyzeCode(
            code = "<?php\nmysqli_query(\$conn, \"SELECT * FROM items WHERE id = \$id\");\n<?= \$_GET['q'] ?>\n?>",
            fileName = "search.php",
            language = SourceLanguage.PHP,
        )
        assertTrue(phpSqliAndXss.findings.any { it.ruleId == "SAST_SQLI_API_SINK" })
        assertTrue(phpSqliAndXss.findings.any { it.ruleId == "SAST_XSS_PHP" })

        val expressXss = analyzer.analyzeCode(
            code = "res.send('<div>' + req.query.name + '</div>');\nconst html = '<a href=\"javascript:void(0)\">x</a>';",
            fileName = "server.js",
            language = SourceLanguage.JAVASCRIPT,
        )
        assertTrue(expressXss.findings.any { it.ruleId == "SAST_XSS_SERVER_RESPONSE" })
        assertTrue(expressXss.findings.any { it.ruleId == "SAST_XSS_INLINE_HANDLER" })

        val vueAndCsharpXss = analyzer.analyzeCode(
            code = "<div v-html=\"userBio\"></div>",
            fileName = "Profile.html",
            language = SourceLanguage.HTML,
        )
        assertTrue(vueAndCsharpXss.findings.any { it.ruleId == "SAST_XSS_DOM" })

        val javaWeakCrypto = analyzer.analyzeCode(
            code = """
                Cipher c = Cipher.getInstance("RC4");
                IvParameterSpec iv = new IvParameterSpec("1234567890123456".getBytes());
                int otp = new java.util.Random().nextInt(999999);
            """.trimIndent(),
            fileName = "Crypto.java",
            language = SourceLanguage.JAVA,
        )
        val cryptoRules = javaWeakCrypto.findings.map { it.ruleId }.toSet()
        assertTrue(cryptoRules.contains("SAST_WEAK_CRYPTO"))
        assertTrue(cryptoRules.contains("SAST_STATIC_IV_KEY"))
        assertTrue(cryptoRules.contains("SAST_INSECURE_RANDOM"))

        val nodeInsecureTls = analyzer.analyzeCode(
            code = "const agent = new https.Agent({ rejectUnauthorized: false });",
            fileName = "client.js",
            language = SourceLanguage.JAVASCRIPT,
        )
        assertTrue(nodeInsecureTls.findings.any { it.ruleId == "SAST_INSECURE_TLS" })

        val safeSample = SourceCodeAnalyzer.QUICK_SAMPLES.first { it.id == "safe" }
        val safeResult = analyzer.analyzeCode(safeSample.code, safeSample.fileName, safeSample.language)
        assertTrue(safeResult.findings.none { it.severity == AuditSeverity.CRITICAL || it.severity == AuditSeverity.HIGH })
    }

    @Test
    fun `firebase rules analyzer flags public firestore rtdb and storage rules`() {
        val analyzer = FirebaseRulesAnalyzer()

        val firestore = analyzer.analyzeRules(
            rulesText = """
                rules_version = '2';
                service cloud.firestore {
                  match /databases/{database}/documents {
                    match /{document=**} {
                      allow read, write: if true;
                    }
                  }
                }
            """.trimIndent(),
            fileName = "firestore.rules",
        )
        assertTrue(firestore.findings.any { it.ruleId == "FB_DSL_PUBLIC_WRITE" })
        assertTrue(firestore.findings.any { it.ruleId == "FB_WILDCARD_MATCH" })
        assertTrue(firestore.findings.any { it.ruleId == "FB_NO_AUTH_CHECK" })

        val rtdb = analyzer.analyzeRules(
            rulesText = """{ "rules": { ".read": true, ".write": true } }""",
            fileName = "database.rules.json",
        )
        assertTrue(rtdb.findings.any { it.ruleId == "FB_RTDB_PUBLIC_READ" })
        assertTrue(rtdb.findings.any { it.ruleId == "FB_RTDB_PUBLIC_WRITE" })

        val storage = analyzer.analyzeRules(
            rulesText = """
                service firebase.storage {
                  match /b/{bucket}/o {
                    match /uploads/{file} {
                      allow write: if request.auth != null;
                    }
                  }
                }
            """.trimIndent(),
            fileName = "storage.rules",
        )
        assertTrue(storage.findings.any { it.ruleId == "FB_STORAGE_NO_SIZE_LIMIT" })
    }

    @Test
    fun `apk text scanner finds leaked key patterns and cleartext endpoints`() {
        val out = mutableListOf<AuditFindingDraft>()
        val fakeKey = "AKIA" + "IOSFODNN7EXAMPLE"
        ApkSecurityAnalyzer.scanTextForSecretsAndUrls(
            text = "aws=$fakeKey\nendpoint=http://insecure-api.example.com/v1",
            entryName = "assets/config.properties",
            out = out,
        )
        assertTrue(out.any { it.ruleId == "APK_SECRET_AWS_KEY" })
        assertTrue(out.any { it.ruleId == "APK_CLEARTEXT_URL" })
    }

    @Test
    fun `apk analyzer classifies permissions and builds readable manifest xml`() {
        val sms = ApkSecurityAnalyzer.classifyPermission("android.permission.READ_SMS", 1, isGranted = true)
        assertTrue(sms.isHighRisk)
        assertTrue(sms.isDangerous)
        assertEquals("SMS & Messaging", sms.category)
        assertEquals(true, sms.isGranted)

        val internet = ApkSecurityAnalyzer.classifyPermission("android.permission.INTERNET", 0, isGranted = true)
        assertFalse(internet.isHighRisk)
        assertFalse(internet.isDangerous)
        assertEquals("Network", internet.category)

        val inspection = ApkSecurityAnalyzer.ApkManifestInspection(
            sourceLabel = "com.test.demo",
            isInstalledApp = true,
            packageName = "com.test.demo",
            appLabel = "Demo App",
            versionName = "2.1.0",
            versionCode = 21L,
            minSdk = 24,
            targetSdk = 35,
            isDebuggable = true,
            allowsBackup = false,
            usesCleartextTraffic = true,
            isTestOnly = false,
            extractNativeLibs = false,
            installerName = "Unknown / Sideloaded",
            isSideloaded = true,
            apkSizeBytes = 2_500_000L,
            signingSubject = "CN=Android Debug",
            isDebugSigned = true,
            hasNetworkSecurityConfig = false,
            permissions = listOf(sms, internet),
            exportedComponents = listOf(
                ApkSecurityAnalyzer.ExportedComponentDetail(
                    name = "com.test.demo.MainActivity",
                    shortName = "MainActivity",
                    type = ApkSecurityAnalyzer.ComponentType.ACTIVITY,
                    exported = true,
                    permission = null,
                    isGuarded = false,
                    isLauncher = true,
                ),
                ApkSecurityAnalyzer.ExportedComponentDetail(
                    name = "com.test.demo.DebugExportedActivity",
                    shortName = "DebugExportedActivity",
                    type = ApkSecurityAnalyzer.ComponentType.ACTIVITY,
                    exported = true,
                    permission = null,
                    isGuarded = false,
                    isLauncher = false,
                ),
            ),
            totalActivities = 2,
            totalServices = 0,
            totalReceivers = 0,
            totalProviders = 0,
            rawManifestXmlPreview = "",
        )
        assertEquals(1, inspection.exposedExportedCount)
        assertEquals(2, inspection.exportedActivities.size)

        val xml = ApkSecurityAnalyzer.buildReconstructedManifestXml(inspection)
        assertTrue(xml.contains("""package="com.test.demo""""))
        assertTrue(xml.contains("""android:debuggable="true""""))
        assertTrue(xml.contains("""android:usesCleartextTraffic="true""""))
        assertTrue(xml.contains("""<uses-permission android:name="android.permission.READ_SMS" />"""))
        assertTrue(xml.contains("""<activity android:name="com.test.demo.DebugExportedActivity" android:exported="true" />"""))
    }

    @Test
    fun `website analyzer normalizes URLs and enforces authorization gate`() = runTest {
        assertEquals("https://example.com", WebsiteSecurityAnalyzer.normalizeTargetUrl("example.com"))
        assertNull(WebsiteSecurityAnalyzer.normalizeTargetUrl("not-a-host"))

        val analyzer = WebsiteSecurityAnalyzer()
        var threw = false
        try {
            analyzer.analyzeTarget("https://example.com", authorizedConfirmed = false)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Expected authorization gate to reject unauthorized scan", threw)
    }

    @Test
    fun `audit scoring deduplicates findings and computes deterministic score and rescan delta`() {
        val f1 = AuditFindingDraft(
            ruleId = "R1", titleEn = "T", titleBn = "T", descriptionEn = "D", descriptionBn = "D",
            severity = AuditSeverity.CRITICAL, affectedFile = "a.kt", location = "Line 1",
            evidence = "e", impactEn = "i", impactBn = "i", confidenceScore = 70, confirmed = true,
            falsePositiveNoteEn = "fp", falsePositiveNoteBn = "fp", owaspCategory = "OWASP",
            cweId = "CWE-1", remediationEn = "fix", remediationBn = "fix", secureCodeExample = "ok",
        )
        val f1Dup = f1.copy(confidenceScore = 95)
        val deduped = AuditScoring.deduplicate(listOf(f1, f1Dup))
        assertEquals(1, deduped.size)
        assertEquals(95, deduped.first().confidenceScore)
        assertEquals(72, AuditScoring.computeSecurityScore(deduped))
        assertEquals(100, AuditScoring.computeSecurityScore(emptyList()))
        assertFalse(AuditScoring.DISCLAIMER_EN.contains("guaranteed 100%"))

        val session = AuditScoring.buildSessionEntity(
            AuditAnalysisOutput(
                scanType = AuditScanType.SOURCE_CODE,
                targetName = "a.kt",
                targetDetail = "Kotlin",
                findings = emptyList(),
                engineVersion = "test",
                startedAtMs = 1L,
                completedAtMs = 2L,
            ),
            previousFindings = listOf(f1Dup.toEntity(1L)),
            previousScanId = 1L,
        )
        assertEquals(1, session.fixedSincePrevious)
        assertNotNull(session.summaryBn)
    }
}
