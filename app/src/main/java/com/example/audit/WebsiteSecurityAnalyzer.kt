package com.example.audit

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Strictly passive, authorized-only defensive Website & API configuration analyzer.
 *
 * Security boundaries:
 * - Requires explicit operator authorization boolean before executing any network call
 * - Performs ONLY a single non-destructive GET/HEAD check (no fuzzing, payloads, or exploitation)
 * - Evaluates TLS version, security headers, CORS misconfiguration, cookie flags,
 *   server banner disclosure, and rate-limit header presence.
 */
class WebsiteSecurityAnalyzer(
    private val client: OkHttpClient = defaultClient(),
) {

    suspend fun analyzeTarget(
        rawUrl: String,
        authorizedConfirmed: Boolean,
        onProgress: (String) -> Unit = {},
    ): AuditAnalysisOutput = withContext(Dispatchers.IO) {
        val startedAt = System.currentTimeMillis()
        require(authorizedConfirmed) {
            "Explicit authorization confirmation is required before checking any website or API."
        }
        val normalizedUrl = normalizeTargetUrl(rawUrl)
            ?: throw IllegalArgumentException("Enter a valid http:// or https:// website or API URL.")

        val findings = mutableListOf<AuditFindingDraft>()
        val isHttps = normalizedUrl.startsWith("https://", ignoreCase = true)

        onProgress("Checking transport security & response headers…")
        val request = Request.Builder()
            .url(normalizedUrl)
            .header("User-Agent", "SafeGuardBD-DefensiveAudit/1.0")
            .get()
            .build()

        var tlsSummary = if (isHttps) "HTTPS" else "HTTP (unencrypted)"
        client.newCall(request).execute().use { response ->
            val handshake = response.handshake
            val headers = response.headers

            if (!isHttps || !response.request.url.isHttps) {
                findings += AuditFindingDraft(
                    ruleId = "WEB_NO_HTTPS",
                    titleEn = "Target Does Not Enforce HTTPS",
                    titleBn = "টার্গেটে HTTPS বাধ্যতামূলক নয়",
                    descriptionEn = "The endpoint responded over unencrypted HTTP without redirecting to HTTPS.",
                    descriptionBn = "টার্গেটটি HTTPS-এ রিডাইরেক্ট না করে সরাসরি অনিরাপদ HTTP-তে সাড়া দিয়েছে।",
                    severity = AuditSeverity.HIGH,
                    affectedFile = normalizedUrl,
                    location = "Transport / TLS",
                    evidence = "Final URL: ${response.request.url}",
                    impactEn = "Credentials, cookies, and API payloads can be intercepted in transit.",
                    impactBn = "লগইন তথ্য ও API ডেটা মাঝপথে পড়া বা পরিবর্তন করা সম্ভব।",
                    confidenceScore = 100,
                    confirmed = true,
                    falsePositiveNoteEn = "Verified directly from HTTP response scheme.",
                    falsePositiveNoteBn = "রেসপন্স প্রোটোকল থেকে সরাসরি যাচাইকৃত।",
                    owaspCategory = "OWASP ASVS V9.1 / A02",
                    cweId = "CWE-319",
                    remediationEn = "Install a valid TLS certificate and redirect all HTTP traffic (301) to HTTPS.",
                    remediationBn = "বৈধ TLS সার্টিফিকেট বসিয়ে সব HTTP ট্রাফিক HTTPS-এ রিডাইরেক্ট করুন।",
                    secureCodeExample = "return 301 https://\$host\$request_uri; # Nginx",
                )
            } else if (handshake != null) {
                val tlsVersion = handshake.tlsVersion.javaName
                tlsSummary = "$tlsVersion · ${handshake.cipherSuite.javaName}"
                if (tlsVersion == "TLSv1" || tlsVersion == "TLSv1.1" || tlsVersion == "SSLv3") {
                    findings += AuditFindingDraft(
                        ruleId = "WEB_LEGACY_TLS",
                        titleEn = "Deprecated TLS Protocol ($tlsVersion)",
                        titleBn = "পুরনো TLS প্রোটোকল ($tlsVersion)",
                        descriptionEn = "The server negotiated a deprecated TLS version.",
                        descriptionBn = "সার্ভারটি একটি পুরনো ও দুর্বল TLS ভার্সন ব্যবহার করছে।",
                        severity = AuditSeverity.HIGH,
                        affectedFile = normalizedUrl,
                        location = "TLS Handshake",
                        evidence = tlsSummary,
                        impactEn = "Susceptible to known protocol downgrade and cryptographic weaknesses.",
                        impactBn = "ক্রিপ্টোগ্রাফিক দুর্বলতা ও ডাউনগ্রেড আক্রমণের ঝুঁকি।",
                        confidenceScore = 100,
                        confirmed = true,
                        falsePositiveNoteEn = "Measured directly from live handshake.",
                        falsePositiveNoteBn = "লাইভ TLS হ্যান্ডশেক থেকে যাচাইকৃত।",
                        owaspCategory = "OWASP ASVS V9.1 / A02",
                        cweId = "CWE-326",
                        remediationEn = "Disable TLS 1.0/1.1 and enable TLS 1.2 and TLS 1.3 only.",
                        remediationBn = "TLS 1.0/1.1 বন্ধ করে শুধু TLS 1.2 ও 1.3 চালু রাখুন।",
                        secureCodeExample = "ssl_protocols TLSv1.2 TLSv1.3;",
                    )
                }
            }

            // Security headers checks
            if (isHttps && headers["Strict-Transport-Security"].isNullOrBlank()) {
                findings += headerMissing(
                    id = "WEB_MISSING_HSTS",
                    url = normalizedUrl,
                    headerName = "Strict-Transport-Security",
                    severity = AuditSeverity.MEDIUM,
                    owasp = "OWASP ASVS V14.4",
                    cwe = "CWE-319",
                    descEn = "HSTS header is missing, allowing SSL-stripping downgrade attempts on first visit.",
                    descBn = "HSTS হেডার না থাকায় প্রথম ভিজিটে ডাউনগ্রেড আক্রমণের ঝুঁকি থাকে।",
                    example = "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                )
            }
            if (headers["Content-Security-Policy"].isNullOrBlank()) {
                findings += headerMissing(
                    id = "WEB_MISSING_CSP",
                    url = normalizedUrl,
                    headerName = "Content-Security-Policy",
                    severity = AuditSeverity.MEDIUM,
                    owasp = "OWASP ASVS V14.4 / A05",
                    cwe = "CWE-693",
                    descEn = "Missing Content-Security-Policy increases the impact of XSS and unauthorized script injection.",
                    descBn = "CSP হেডার না থাকলে XSS আক্রমণের প্রভাব বেড়ে যায়।",
                    example = "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';",
                )
            }
            if (headers["X-Content-Type-Options"]?.equals("nosniff", ignoreCase = true) != true) {
                findings += headerMissing(
                    id = "WEB_MISSING_XCTO",
                    url = normalizedUrl,
                    headerName = "X-Content-Type-Options: nosniff",
                    severity = AuditSeverity.LOW,
                    owasp = "OWASP ASVS V14.4",
                    cwe = "CWE-16",
                    descEn = "Missing nosniff allows browsers to MIME-sniff responses into executable content.",
                    descBn = "nosniff না থাকায় ব্রাউজার ভুল MIME টাইপ অনুমান করতে পারে।",
                    example = "X-Content-Type-Options: nosniff",
                )
            }
            if (headers["X-Frame-Options"].isNullOrBlank() &&
                headers["Content-Security-Policy"]?.contains("frame-ancestors", ignoreCase = true) != true
            ) {
                findings += headerMissing(
                    id = "WEB_MISSING_CLICKJACKING",
                    url = normalizedUrl,
                    headerName = "X-Frame-Options / frame-ancestors",
                    severity = AuditSeverity.LOW,
                    owasp = "OWASP ASVS V14.4",
                    cwe = "CWE-1021",
                    descEn = "Missing framing protections may allow clickjacking inside third-party iframes.",
                    descBn = "ফ্রেম সুরক্ষা না থাকলে ক্লিকজ্যাকিং ঝুঁকি তৈরি হতে পারে।",
                    example = "X-Frame-Options: DENY",
                )
            }
            if (headers["Referrer-Policy"].isNullOrBlank()) {
                findings += headerMissing(
                    id = "WEB_MISSING_REFERRER",
                    url = normalizedUrl,
                    headerName = "Referrer-Policy",
                    severity = AuditSeverity.INFORMATIONAL,
                    owasp = "OWASP ASVS V14.4",
                    cwe = "CWE-200",
                    descEn = "Referrer-Policy is unset; full URLs may leak to external links.",
                    descBn = "Referrer-Policy না থাকলে বাহ্যিক লিংকে URL তথ্য ফাঁস হতে পারে।",
                    example = "Referrer-Policy: strict-origin-when-cross-origin",
                )
            }

            // CORS check
            val acao = headers["Access-Control-Allow-Origin"]
            val acac = headers["Access-Control-Allow-Credentials"]
            if (acao == "*" && acac.equals("true", ignoreCase = true)) {
                findings += AuditFindingDraft(
                    ruleId = "WEB_CORS_WILDCARD_CREDS",
                    titleEn = "Overly Permissive CORS With Credentials",
                    titleBn = "অতিরিক্ত উন্মুক্ত CORS কনফিগারেশন",
                    descriptionEn = "Server returns wildcard Access-Control-Allow-Origin: * alongside Allow-Credentials: true.",
                    descriptionBn = "সার্ভার Allow-Credentials: true এর সাথে wildcard CORS (*) পাঠাচ্ছে।",
                    severity = AuditSeverity.HIGH,
                    affectedFile = normalizedUrl,
                    location = "HTTP CORS Headers",
                    evidence = "ACAO=$acao, ACAC=$acac",
                    impactEn = "Untrusted origins may attempt cross-origin authenticated reads.",
                    impactBn = "অননুমোদিত ডোমেইন থেকে ডেটা পড়ার ঝুঁকি তৈরি হয়।",
                    confidenceScore = 95,
                    confirmed = true,
                    falsePositiveNoteEn = "Verified directly from response headers.",
                    falsePositiveNoteBn = "রেসপন্স হেডার থেকে সরাসরি যাচাইকৃত।",
                    owaspCategory = "OWASP ASVS V14.5 / A05",
                    cweId = "CWE-942",
                    remediationEn = "Allow-list exact trusted origins instead of wildcard *.",
                    remediationBn = "wildcard * বাদ দিয়ে শুধু নির্দিষ্ট ট্রাস্টেড অরিজিন allow করুন।",
                    secureCodeExample = "Access-Control-Allow-Origin: https://app.example.com",
                )
            }

            // Cookie security flags
            val setCookies = headers.values("Set-Cookie")
            for (cookie in setCookies) {
                val missingFlags = buildList {
                    if (isHttps && !cookie.contains("Secure", ignoreCase = true)) add("Secure")
                    if (!cookie.contains("HttpOnly", ignoreCase = true)) add("HttpOnly")
                    if (!cookie.contains("SameSite", ignoreCase = true)) add("SameSite")
                }
                if (missingFlags.isNotEmpty()) {
                    val cookieName = cookie.substringBefore('=').take(40)
                    findings += AuditFindingDraft(
                        ruleId = "WEB_COOKIE_FLAGS_$cookieName",
                        titleEn = "Cookie '$cookieName' Missing Security Flags",
                        titleBn = "'$cookieName' কুকিতে নিরাপত্তা ফ্ল্যাগ অনুপস্থিত",
                        descriptionEn = "Missing flags: ${missingFlags.joinToString(", ")}.",
                        descriptionBn = "অনুপস্থিত ফ্ল্যাগ: ${missingFlags.joinToString(", ")}।",
                        severity = AuditSeverity.MEDIUM,
                        affectedFile = normalizedUrl,
                        location = "Set-Cookie header",
                        evidence = "$cookieName=... (missing ${missingFlags.joinToString("/")})",
                        impactEn = "Increases exposure to XSS theft, CSRF, or cleartext cookie leakage.",
                        impactBn = "XSS, CSRF বা HTTP-এর মাধ্যমে কুকি ফাঁসের ঝুঁকি বাড়ে।",
                        confidenceScore = 90,
                        confirmed = true,
                        falsePositiveNoteEn = "Non-session UI preference cookies may intentionally omit HttpOnly.",
                        falsePositiveNoteBn = "সেশন ছাড়া সাধারণ UI কুকিতে HttpOnly না থাকলেও সমস্যা কম।",
                        owaspCategory = "OWASP ASVS V3.4",
                        cweId = "CWE-614",
                        remediationEn = "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                        remediationBn = "সেশন কুকিতে Secure, HttpOnly ও SameSite=Lax/Strict দিন।",
                        secureCodeExample = "Set-Cookie: sid=...; Path=/; Secure; HttpOnly; SameSite=Lax",
                    )
                }
            }

            // Version disclosure
            val serverHeader = headers["Server"] ?: headers["X-Powered-By"]
            if (!serverHeader.isNullOrBlank() && Regex("""\d+\.\d+""").containsMatchIn(serverHeader)) {
                findings += AuditFindingDraft(
                    ruleId = "WEB_SERVER_DISCLOSURE",
                    titleEn = "Server / Framework Version Disclosed",
                    titleBn = "সার্ভার/ফ্রেমওয়ার্ক ভার্সন প্রকাশিত",
                    descriptionEn = "Response headers expose detailed software versions, aiding attacker reconnaissance.",
                    descriptionBn = "রেসপন্স হেডারে সফটওয়্যার ভার্সন দেখা যাচ্ছে, যা তথ্য সংগ্রহে সাহায্য করে।",
                    severity = AuditSeverity.LOW,
                    affectedFile = normalizedUrl,
                    location = "Server / X-Powered-By",
                    evidence = serverHeader.take(80),
                    impactEn = "Helps attackers identify version-specific CVEs.",
                    impactBn = "নির্দিষ্ট ভার্সনের দুর্বলতা খুঁজে পেতে সাহায্য করে।",
                    confidenceScore = 95,
                    confirmed = true,
                    falsePositiveNoteEn = "Banner hiding is defense-in-depth hardening.",
                    falsePositiveNoteBn = "এটি অতিরিক্ত হার্ডেনিং পদক্ষেপ।",
                    owaspCategory = "OWASP ASVS V14.3 / A05",
                    cweId = "CWE-200",
                    remediationEn = "Disable detailed Server and X-Powered-By headers in production.",
                    remediationBn = "প্রোডাকশনে Server ও X-Powered-By ভার্সন তথ্য বন্ধ রাখুন।",
                    secureCodeExample = "server_tokens off; # Nginx",
                )
            }

            // Rate-limit header observation
            val hasRateLimit = headers["X-RateLimit-Limit"] != null ||
                headers["RateLimit-Limit"] != null ||
                headers["Retry-After"] != null
            if (!hasRateLimit) {
                findings += AuditFindingDraft(
                    ruleId = "WEB_RATE_LIMIT_NOT_OBSERVED",
                    titleEn = "No Rate-Limit Headers Observed",
                    titleBn = "রেট-লিমিট হেডার দেখা যায়নি",
                    descriptionEn = "No standard rate-limit headers were observed on this single passive response. Confirm API throttling is enforced server-side.",
                    descriptionBn = "এই একক রেসপন্সে রেট-লিমিট হেডার পাওয়া যায়নি। সার্ভারে API throttling চালু আছে কিনা নিশ্চিত করুন।",
                    severity = AuditSeverity.INFORMATIONAL,
                    affectedFile = normalizedUrl,
                    location = "API Response Headers",
                    evidence = "No RateLimit-* / X-RateLimit-* header present",
                    impactEn = "If unthrottled, endpoints may be abused for brute-force or resource exhaustion.",
                    impactBn = "থ্রটলিং না থাকলে ব্রুট-ফোর্স বা অতিরিক্ত রিকোয়েস্টের ঝুঁকি থাকে।",
                    confidenceScore = 50,
                    confirmed = false,
                    falsePositiveNoteEn = "Many APIs enforce rate limits silently without exposing headers.",
                    falsePositiveNoteBn = "অনেক সার্ভার হেডার ছাড়াই নীরবে রেট-লিমিট কার্যকর করে।",
                    owaspCategory = "OWASP ASVS V13.1 / API4",
                    cweId = "CWE-770",
                    remediationEn = "Configure per-IP/user rate limits on auth and expensive API routes.",
                    remediationBn = "লগইন ও ভারী API এন্ডপয়েন্টে রেট-লিমিট চালু করুন।",
                    secureCodeExample = "limit_req_zone \$binary_remote_addr zone=api:10m rate=10r/s;",
                )
            }
        }

        AuditAnalysisOutput(
            scanType = AuditScanType.WEBSITE_API,
            targetName = normalizedUrl,
            targetDetail = "Passive check · $tlsSummary",
            findings = AuditScoring.deduplicate(findings),
            engineVersion = ENGINE_VERSION,
            startedAtMs = startedAt,
            completedAtMs = System.currentTimeMillis(),
        )
    }

    private fun headerMissing(
        id: String,
        url: String,
        headerName: String,
        severity: AuditSeverity,
        owasp: String,
        cwe: String,
        descEn: String,
        descBn: String,
        example: String,
    ) = AuditFindingDraft(
        ruleId = id,
        titleEn = "Missing $headerName Header",
        titleBn = "$headerName হেডার অনুপস্থিত",
        descriptionEn = descEn,
        descriptionBn = descBn,
        severity = severity,
        affectedFile = url,
        location = "HTTP Response Headers",
        evidence = "$headerName not present",
        impactEn = "Weakened browser-side defense-in-depth protections.",
        impactBn = "ব্রাউজার-ভিত্তিক অতিরিক্ত নিরাপত্তা স্তর দুর্বল হয়।",
        confidenceScore = 95,
        confirmed = true,
        falsePositiveNoteEn = "Static JSON APIs may have slightly different header needs than HTML web apps.",
        falsePositiveNoteBn = "HTML পেজ ও JSON API-তে হেডার প্রয়োজন কিছুটা ভিন্ন হতে পারে।",
        owaspCategory = owasp,
        cweId = cwe,
        remediationEn = "Configure your reverse proxy or backend middleware to emit $headerName.",
        remediationBn = "সার্ভার বা রিভার্স প্রক্সি থেকে $headerName হেডার পাঠান।",
        secureCodeExample = example,
    )

    companion object {
        const val ENGINE_VERSION = "web-passive-1.0"

        fun normalizeTargetUrl(raw: String): String? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val candidate = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
                trimmed
            } else {
                "https://$trimmed"
            }
            return runCatching {
                val uri = java.net.URI(candidate)
                val host = uri.host ?: return null
                if (!host.contains('.')) return null
                candidate
            }.getOrNull()
        }

        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .callTimeout(18, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }
}
