package com.example

import android.content.Context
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
 * Manual dependency container for SafeGuard BD (100% no-VPN on-device security suite).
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

    val securityRepository = SecurityRepository(
        threatDomainDao = database.threatDomainDao(),
        userDomainRuleDao = database.userDomainRuleDao(),
        alertDao = database.securityAlertDao(),
        metricsDao = database.securityMetricsDao(),
        preferencesDao = database.securityPreferencesDao(),
        threatEngine = threatEngine,
    )

    init {
        ThreatNotificationHelper.ensureChannels(appContext)
    }
}
