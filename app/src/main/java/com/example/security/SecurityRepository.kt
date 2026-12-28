package com.example.security

import com.example.data.local.SecurityAlertDao
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityMetricsDao
import com.example.data.local.SecurityMetricsEntity
import com.example.data.local.SecurityPreferencesDao
import com.example.data.local.SecurityPreferencesEntity
import com.example.data.local.ThreatDomainDao
import com.example.data.local.ThreatDomainEntity
import com.example.data.local.UserDomainRuleDao
import com.example.data.local.UserDomainRuleEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map

/**
 * Central Room repository for SafeGuard BD (no VPN).
 * Handles threat database cache, custom blacklist/whitelist rules, real telemetry counters,
 * SMS phishing alerts, installed-app threat alerts, and spyware check preferences.
 */
class SecurityRepository(
    private val threatDomainDao: ThreatDomainDao,
    private val userDomainRuleDao: UserDomainRuleDao,
    private val alertDao: SecurityAlertDao,
    private val metricsDao: SecurityMetricsDao,
    private val preferencesDao: SecurityPreferencesDao,
    private val threatEngine: DomainThreatEngine,
) {
    val threatDomainsFlow: Flow<List<ThreatDomainEntity>> = threatDomainDao.observeAll()
    val userRulesFlow: Flow<List<UserDomainRuleEntity>> = userDomainRuleDao.observeAll()
    val alertsFlow: Flow<List<SecurityAlertEntity>> = alertDao.observeRecent(200)
    val latestUnresolvedAppThreatFlow: Flow<SecurityAlertEntity?> =
        alertDao.observeLatestUnresolvedAppThreat()
    val metricsFlow: Flow<SecurityMetricsEntity> =
        metricsDao.observeMetrics().map { it ?: SecurityMetricsEntity() }
    val preferencesFlow: Flow<SecurityPreferencesEntity> =
        preferencesDao.observePreferences().map { it ?: SecurityPreferencesEntity() }

    suspend fun ensureSeededAndLoadRules() {
        if (metricsDao.getMetrics() == null) {
            metricsDao.upsert(SecurityMetricsEntity())
        }
        if (preferencesDao.getPreferences() == null) {
            preferencesDao.upsert(SecurityPreferencesEntity())
        }
        if (threatDomainDao.count() == 0) {
            val now = System.currentTimeMillis()
            threatDomainDao.upsertAll(baselineDomains(now))
            val current = metricsDao.getMetrics() ?: SecurityMetricsEntity()
            metricsDao.upsert(
                current.copy(
                    threatDbVersion = BASELINE_DB_VERSION,
                    lastThreatDbUpdateMs = now,
                ),
            )
        }
        reloadEngineSnapshot()
        pruneExpiredAlerts()
    }

    suspend fun reloadEngineSnapshot() {
        val threats = threatDomainDao.getAll()
        val rules = userDomainRuleDao.getAll()
        threatEngine.updateRules(
            maliciousDomains = threats.filter { it.category == CATEGORY_MALICIOUS }.map { it.domain }.toSet(),
            phishingDomains = threats.filter { it.category == CATEGORY_PHISHING }.map { it.domain }.toSet(),
            suspiciousDomains = threats.filter { it.category == CATEGORY_SUSPICIOUS }.map { it.domain }.toSet(),
            safeDomains = threats.filter { it.category == CATEGORY_SAFE }.map { it.domain }.toSet(),
            userBlacklist = rules.filter { it.ruleType == RULE_BLACKLIST }.map { it.domain }.toSet(),
            userWhitelist = rules.filter { it.ruleType == RULE_WHITELIST }.map { it.domain }.toSet(),
        )
    }

    fun observeAndSyncEngine(): Flow<Unit> {
        return combine(threatDomainsFlow, userRulesFlow) { threats, rules ->
            threatEngine.updateRules(
                maliciousDomains = threats.filter { it.category == CATEGORY_MALICIOUS }.map { it.domain }.toSet(),
                phishingDomains = threats.filter { it.category == CATEGORY_PHISHING }.map { it.domain }.toSet(),
                suspiciousDomains = threats.filter { it.category == CATEGORY_SUSPICIOUS }.map { it.domain }.toSet(),
                safeDomains = threats.filter { it.category == CATEGORY_SAFE }.map { it.domain }.toSet(),
                userBlacklist = rules.filter { it.ruleType == RULE_BLACKLIST }.map { it.domain }.toSet(),
                userWhitelist = rules.filter { it.ruleType == RULE_WHITELIST }.map { it.domain }.toSet(),
            )
        }
    }

    suspend fun getPreferences(): SecurityPreferencesEntity {
        if (preferencesDao.getPreferences() == null) {
            preferencesDao.upsert(SecurityPreferencesEntity())
        }
        return preferencesDao.getPreferences() ?: SecurityPreferencesEntity()
    }

    suspend fun updatePreferences(transform: (SecurityPreferencesEntity) -> SecurityPreferencesEntity) {
        val updated = transform(getPreferences())
        preferencesDao.upsert(updated)
    }

    suspend fun recordSmsScanned(isThreat: Boolean) {
        ensureMetricsRow()
        metricsDao.incrementCounters(smsDelta = 1L, smsThreatDelta = if (isThreat) 1L else 0L)
    }

    suspend fun recordAppScanned(isFlagged: Boolean) {
        ensureMetricsRow()
        metricsDao.incrementCounters(appDelta = 1L, appFlaggedDelta = if (isFlagged) 1L else 0L)
    }

    suspend fun recordBatchAppsScanned(total: Int, flagged: Int) {
        ensureMetricsRow()
        metricsDao.incrementCounters(appDelta = total.toLong(), appFlaggedDelta = flagged.toLong())
    }

    suspend fun recordUrlScanned() {
        ensureMetricsRow()
        metricsDao.incrementCounters(urlDelta = 1L)
    }

    suspend fun markSpyAuditCompleted(atMs: Long = System.currentTimeMillis()) {
        val current = metricsDao.getMetrics() ?: SecurityMetricsEntity()
        metricsDao.upsert(current.copy(lastSpyAuditMs = atMs))
    }

    suspend fun saveSmsThreat(result: SmsPhishingAnalyzer.SmsScanResult) {
        if (!result.shouldAlert) return
        val firstUrl = result.flaggedUrls.firstOrNull()?.normalizedDomain
        val detail = buildString {
            if (!firstUrl.isNullOrBlank()) append("Link: $firstUrl · ")
            append(result.reasons.joinToString(" ").ifBlank { "Potential phishing SMS detected." })
        }
        alertDao.insert(
            SecurityAlertEntity(
                alertType = ALERT_SMS_PHISHING,
                threatClass = result.threatClass.name,
                title = if (result.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
                    "Phishing SMS Detected"
                } else {
                    "Suspicious SMS Alert"
                },
                target = result.sender,
                detail = detail,
                riskScore = result.riskScore,
                timestampMs = result.timestampMs,
            ),
        )
    }

    suspend fun saveAppThreat(report: InstalledAppScanner.AppScanReport) {
        if (!report.shouldRecommendUninstall) return
        val detail = buildString {
            if (report.flaggedUrls.isNotEmpty()) {
                append("URLs: ${report.flaggedUrls.joinToString(", ")} · ")
            }
            append(report.findings.joinToString(" | ") { it.title })
        }
        alertDao.insert(
            SecurityAlertEntity(
                alertType = ALERT_APP_THREAT,
                threatClass = report.threatClass.name,
                title = if (report.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
                    "Dangerous App: ${report.appLabel}"
                } else {
                    "Risky App: ${report.appLabel}"
                },
                target = report.packageName,
                detail = detail,
                riskScore = report.riskScore,
                targetPackage = report.packageName,
                resolved = false,
                timestampMs = report.scannedAtMs,
            ),
        )
    }

    suspend fun saveUrlThreat(result: UrlPhishingScanner.ScanResult) {
        val domain = result.normalizedDomain ?: return
        if (result.threatClass != DomainThreatEngine.ThreatClass.MALICIOUS &&
            result.threatClass != DomainThreatEngine.ThreatClass.SUSPICIOUS
        ) {
            return
        }
        alertDao.insert(
            SecurityAlertEntity(
                alertType = ALERT_URL_THREAT,
                threatClass = result.threatClass.name,
                title = "Flagged URL: $domain",
                target = domain,
                detail = result.summary,
                riskScore = result.riskScore,
                timestampMs = result.scannedAtMs,
            ),
        )
    }

    suspend fun markAppAlertResolved(packageName: String) {
        alertDao.markPackageResolved(packageName)
    }

    suspend fun addOrUpdateUserRule(
        rawDomain: String,
        ruleType: String,
        note: String = "",
    ): Result<String> {
        val normalized = DomainThreatEngine.normalizeDomain(rawDomain)
            ?: return Result.failure(IllegalArgumentException("Enter a valid domain (e.g., example.com)."))
        userDomainRuleDao.upsert(
            UserDomainRuleEntity(
                domain = normalized,
                ruleType = ruleType,
                note = note.trim(),
                createdAtMs = System.currentTimeMillis(),
            ),
        )
        reloadEngineSnapshot()
        return Result.success(normalized)
    }

    suspend fun deleteUserRule(domain: String) {
        userDomainRuleDao.deleteByDomain(domain)
        reloadEngineSnapshot()
    }

    suspend fun pruneExpiredAlerts(): Int {
        val prefs = getPreferences()
        val cutoff = System.currentTimeMillis() - (prefs.historyRetentionDays.toLong() * 86_400_000L)
        return alertDao.deleteOlderThan(cutoff)
    }

    suspend fun clearAlerts() {
        alertDao.clearAll()
    }

    private suspend fun ensureMetricsRow() {
        if (metricsDao.getMetrics() == null) {
            metricsDao.upsert(SecurityMetricsEntity())
        }
    }

    companion object {
        const val CATEGORY_MALICIOUS = "MALICIOUS"
        const val CATEGORY_PHISHING = "PHISHING"
        const val CATEGORY_SUSPICIOUS = "SUSPICIOUS"
        const val CATEGORY_SAFE = "SAFE"

        const val RULE_BLACKLIST = "BLACKLIST"
        const val RULE_WHITELIST = "WHITELIST"

        const val ALERT_SMS_PHISHING = "SMS_PHISHING"
        const val ALERT_APP_THREAT = "APP_THREAT"
        const val ALERT_URL_THREAT = "URL_THREAT"

        const val BASELINE_DB_VERSION = "2.0.0-ondevice"

        fun baselineDomains(nowMs: Long): List<ThreatDomainEntity> = listOf(
            ThreatDomainEntity("malware-test.safeguard.invalid", CATEGORY_MALICIOUS, "BUILTIN_BASELINE", "Controlled malware test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("botnet-c2.safeguard.invalid", CATEGORY_MALICIOUS, "BUILTIN_BASELINE", "Controlled C2 test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("phishing-test.safeguard.invalid", CATEGORY_PHISHING, "BUILTIN_BASELINE", "Controlled phishing test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("bkash-kyc-verify.safeguard.invalid", CATEGORY_PHISHING, "BUILTIN_BASELINE", "Simulated BD MFS KYC phishing domain", nowMs),
            ThreatDomainEntity("nagad-otp-claim.safeguard.invalid", CATEGORY_PHISHING, "BUILTIN_BASELINE", "Simulated BD OTP lure phishing domain", nowMs),
            ThreatDomainEntity("suspicious-test.safeguard.invalid", CATEGORY_SUSPICIOUS, "BUILTIN_BASELINE", "Controlled suspicious reputation test domain", nowMs),
            ThreatDomainEntity("example.com", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official RFC-2606 safe verification domain", nowMs),
            ThreatDomainEntity("bkash.com", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official verified service domain", nowMs),
            ThreatDomainEntity("nagad.com.bd", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official verified service domain", nowMs),
            ThreatDomainEntity("dutchbanglabank.com", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official verified service domain", nowMs),
            ThreatDomainEntity("sonalibank.com.bd", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official verified service domain", nowMs),
            ThreatDomainEntity("bracbank.com", CATEGORY_SAFE, "BUILTIN_BASELINE", "Official verified service domain", nowMs),
        )
    }
}
