package com.example

import android.content.Context
import com.example.audit.ApkSecurityAnalyzer
import com.example.audit.FirebaseRulesAnalyzer
import com.example.audit.PluggableLlmAdvisor
import com.example.audit.SourceCodeAnalyzer
import com.example.audit.WebsiteSecurityAnalyzer
import com.example.data.local.SafeGuardDatabase
import com.example.security.DomainThreatEngine
import com.example.security.InstalledAppScanner
import com.example.security.SecurityRepository
import com.example.security.SmsInboxScanner
import com.example.security.SmsPhishingAnalyzer
import com.example.security.SpywareDetector
import com.example.security.ThreatNotificationHelper
import com.example.security.UrlPhishingScanner

/**
 * Manual dependency container for SafeGuard BD (by SPR IT ZONE).
 */
class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    val database: SafeGuardDatabase = SafeGuardDatabase.getInstance(appContext)

    val threatEngine = DomainThreatEngine()
    val urlScanner = UrlPhishingScanner(threatEngine)
    val smsAnalyzer = SmsPhishingAnalyzer(urlScanner)
    val smsInboxScanner = SmsInboxScanner(appContext, smsAnalyzer)
    val spywareDetector = SpywareDetector(appContext)
    val appScanner = InstalledAppScanner(appContext, urlScanner)

    // Universal AI Security Agent engines (SPR IT ZONE)
    val apkSecurityAnalyzer = ApkSecurityAnalyzer(appContext)
    val sourceCodeAnalyzer = SourceCodeAnalyzer()
    val websiteSecurityAnalyzer = WebsiteSecurityAnalyzer()
    val firebaseRulesAnalyzer = FirebaseRulesAnalyzer()
    val llmAdvisor = PluggableLlmAdvisor()

    val securityRepository = SecurityRepository(
        threatDomainDao = database.threatDomainDao(),
        userDomainRuleDao = database.userDomainRuleDao(),
        senderRuleDao = database.senderRuleDao(),
        alertDao = database.securityAlertDao(),
        metricsDao = database.securityMetricsDao(),
        preferencesDao = database.securityPreferencesDao(),
        threatEngine = threatEngine,
        smsAnalyzer = smsAnalyzer,
    )

    init {
        ThreatNotificationHelper.ensureChannels(appContext)
    }
}
