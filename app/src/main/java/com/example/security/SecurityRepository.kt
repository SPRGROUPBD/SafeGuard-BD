package com.example.security

import com.example.data.local.SecurityAlertDao
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityMetricsDao
import com.example.data.local.SecurityMetricsEntity
import com.example.data.local.SecurityPreferencesDao
import com.example.data.local.SecurityPreferencesEntity
import com.example.data.local.SenderRuleDao
import com.example.data.local.SenderRuleEntity
import com.example.data.local.ThreatDomainDao
import com.example.data.local.ThreatDomainEntity
import com.example.data.local.UserDomainRuleDao
import com.example.data.local.UserDomainRuleEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map

/**
 * Central Room repository for SafeGuard BD (no VPN, Firebase-free pluggable feed).
 */
class SecurityRepository(
    private val threatDomainDao: ThreatDomainDao,
    private val userDomainRuleDao: UserDomainRuleDao,
    private val senderRuleDao: SenderRuleDao,
    private val alertDao: SecurityAlertDao,
    private val metricsDao: SecurityMetricsDao,
    private val preferencesDao: SecurityPreferencesDao,
    private val threatEngine: DomainThreatEngine,
    private val smsAnalyzer: SmsPhishingAnalyzer,
) {
    val threatDomainsFlow: Flow<List<ThreatDomainEntity>> = threatDomainDao.observeAll()
    val userRulesFlow: Flow<List<UserDomainRuleEntity>> = userDomainRuleDao.observeAll()
    val senderRulesFlow: Flow<List<SenderRuleEntity>> = senderRuleDao.observeAll()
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
        val senders = senderRuleDao.getAll()

        threatEngine.updateRules(
            maliciousDomains = threats.filter { it.category == CATEGORY_MALICIOUS }.map { it.domain }.toSet(),
            phishingDomains = threats.filter { it.category == CATEGORY_PHISHING }.map { it.domain }.toSet(),
            suspiciousDomains = threats.filter { it.category == CATEGORY_SUSPICIOUS }.map { it.domain }.toSet(),
            safeDomains = threats.filter { it.category == CATEGORY_SAFE }.map { it.domain }.toSet(),
            userBlacklist = rules.filter { it.ruleType == RULE_BLACKLIST }.map { it.domain }.toSet(),
            userWhitelist = rules.filter { it.ruleType == RULE_WHITELIST }.map { it.domain }.toSet(),
        )
        smsAnalyzer.updateSenderRules(
            blacklistedSenders = senders.filter { it.ruleType == RULE_BLACKLIST }.map { it.sender }.toSet(),
            whitelistedSenders = senders.filter { it.ruleType == RULE_WHITELIST }.map { it.sender }.toSet(),
            knownSpamSenders = senders.filter { it.ruleType == RULE_SPAM_FEED }.map { it.sender }.toSet(),
        )
    }

    fun observeAndSyncEngines(): Flow<Unit> {
        return combine(threatDomainsFlow, userRulesFlow, senderRulesFlow) { threats, rules, senders ->
            threatEngine.updateRules(
                maliciousDomains = threats.filter { it.category == CATEGORY_MALICIOUS }.map { it.domain }.toSet(),
                phishingDomains = threats.filter { it.category == CATEGORY_PHISHING }.map { it.domain }.toSet(),
                suspiciousDomains = threats.filter { it.category == CATEGORY_SUSPICIOUS }.map { it.domain }.toSet(),
                safeDomains = threats.filter { it.category == CATEGORY_SAFE }.map { it.domain }.toSet(),
                userBlacklist = rules.filter { it.ruleType == RULE_BLACKLIST }.map { it.domain }.toSet(),
                userWhitelist = rules.filter { it.ruleType == RULE_WHITELIST }.map { it.domain }.toSet(),
            )
            smsAnalyzer.updateSenderRules(
                blacklistedSenders = senders.filter { it.ruleType == RULE_BLACKLIST }.map { it.sender }.toSet(),
                whitelistedSenders = senders.filter { it.ruleType == RULE_WHITELIST }.map { it.sender }.toSet(),
                knownSpamSenders = senders.filter { it.ruleType == RULE_SPAM_FEED }.map { it.sender }.toSet(),
            )
        }
    }

    /**
     * Fetches & applies threat intelligence from any Firebase-free [ThreatFeedProvider]
     * (HTTPS JSON feed URL, Cloudflare Workers, GitHub raw, REST backend, etc.).
     */
    suspend fun updateFromThreatFeed(provider: ThreatFeedProvider): FeedUpdateResult {
        val result = provider.fetchLatestFeed()
        if (result is FeedUpdateResult.Success) {
            val payload = result.payload
            val domainEntities = buildList {
                payload.maliciousDomains.forEach { d ->
                    add(ThreatDomainEntity(d, CATEGORY_MALICIOUS, SOURCE_CLOUD_FEED, "Cloud feed malware", payload.updatedAtMs))
                }
                payload.phishingDomains.forEach { d ->
                    add(ThreatDomainEntity(d, CATEGORY_PHISHING, SOURCE_CLOUD_FEED, "Cloud feed phishing", payload.updatedAtMs))
                }
                payload.suspiciousDomains.forEach { d ->
                    add(ThreatDomainEntity(d, CATEGORY_SUSPICIOUS, SOURCE_CLOUD_FEED, "Cloud feed suspicious", payload.updatedAtMs))
                }
                payload.safeDomains.forEach { d ->
                    add(ThreatDomainEntity(d, CATEGORY_SAFE, SOURCE_CLOUD_FEED, "Cloud feed verified safe", payload.updatedAtMs))
                }
            }
            val senderEntities = payload.spamSenders.mapNotNull { raw ->
                SmsPhishingAnalyzer.normalizeSender(raw)?.let { norm ->
                    SenderRuleEntity(
                        sender = norm,
                        ruleType = RULE_SPAM_FEED,
                        note = "Imported spam sender",
                        source = SOURCE_CLOUD_FEED,
                        createdAtMs = payload.updatedAtMs,
                    )
                }
            }
            threatDomainDao.deleteBySource(SOURCE_CLOUD_FEED)
            if (domainEntities.isNotEmpty()) threatDomainDao.upsertAll(domainEntities)
            senderRuleDao.deleteBySource(SOURCE_CLOUD_FEED)
            if (senderEntities.isNotEmpty()) senderRuleDao.upsertAll(senderEntities)

            val current = metricsDao.getMetrics() ?: SecurityMetricsEntity()
            metricsDao.upsert(
                current.copy(
                    threatDbVersion = payload.version,
                    lastThreatDbUpdateMs = payload.updatedAtMs,
                ),
            )
            reloadEngineSnapshot()
        }
        return result
    }

    suspend fun getPreferences(): SecurityPreferencesEntity {
        if (preferencesDao.getPreferences() == null) {
            preferencesDao.upsert(SecurityPreferencesEntity())
        }
        return preferencesDao.getPreferences() ?: SecurityPreferencesEntity()
    }

    suspend fun updatePreferences(transform: (SecurityPreferencesEntity) -> SecurityPreferencesEntity) {
        preferencesDao.upsert(transform(getPreferences()))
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
            if (result.isSpam) append("[SPAM] ")
            append(result.reasons.joinToString(" ").ifBlank { "Potential phishing SMS detected." })
        }
        alertDao.insert(
            SecurityAlertEntity(
                alertType = ALERT_SMS_PHISHING,
                threatClass = result.threatClass.name,
                title = when {
                    result.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS -> "Phishing / Blocked SMS"
                    result.isSpam -> "Spam SMS Flagged"
                    else -> "Suspicious SMS Alert"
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
        ) return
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

    suspend fun addOrUpdateSenderRule(
        rawSender: String,
        ruleType: String,
        note: String = "",
    ): Result<String> {
        val normalized = SmsPhishingAnalyzer.normalizeSender(rawSender)
            ?: return Result.failure(IllegalArgumentException("Enter a valid phone number or sender ID."))
        senderRuleDao.upsert(
            SenderRuleEntity(
                sender = normalized,
                ruleType = ruleType,
                note = note.trim(),
                source = "USER",
                createdAtMs = System.currentTimeMillis(),
            ),
        )
        reloadEngineSnapshot()
        return Result.success(normalized)
    }

    suspend fun deleteSenderRule(sender: String) {
        senderRuleDao.deleteBySender(sender)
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
        const val RULE_SPAM_FEED = "SPAM_FEED"

        const val SOURCE_BASELINE = "BUILTIN_BASELINE"
        const val SOURCE_CLOUD_FEED = "CLOUD_FEED"

        const val ALERT_SMS_PHISHING = "SMS_PHISHING"
        const val ALERT_APP_THREAT = "APP_THREAT"
        const val ALERT_URL_THREAT = "URL_THREAT"

        const val BASELINE_DB_VERSION = "2.1.0-offline"

        fun baselineDomains(nowMs: Long): List<ThreatDomainEntity> = listOf(
            // Controlled RFC-2606 malware / C2 / phishing test intelligence
            ThreatDomainEntity("malware-test.safeguard.invalid", CATEGORY_MALICIOUS, SOURCE_BASELINE, "Controlled malware test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("botnet-c2.safeguard.invalid", CATEGORY_MALICIOUS, SOURCE_BASELINE, "Controlled C2 test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("apk-dropper.safeguard.invalid", CATEGORY_MALICIOUS, SOURCE_BASELINE, "Controlled fake-APK dropper test domain", nowMs),
            ThreatDomainEntity("phishing-test.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Controlled phishing test domain (RFC 2606)", nowMs),
            ThreatDomainEntity("bkash-kyc-verify.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated bKash KYC phishing domain", nowMs),
            ThreatDomainEntity("nagad-otp-claim.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated Nagad OTP lure phishing domain", nowMs),
            ThreatDomainEntity("rocket-pin-update.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated Rocket PIN phishing domain", nowMs),
            ThreatDomainEntity("dbbl-card-unlock.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated DBBL card unlock phishing domain", nowMs),
            ThreatDomainEntity("nid-verify-bd.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated NID verification scam domain", nowMs),
            ThreatDomainEntity("desco-duebill-pay.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated utility disconnection scam domain", nowMs),
            ThreatDomainEntity("sundarban-parcel-fee.safeguard.invalid", CATEGORY_PHISHING, SOURCE_BASELINE, "Simulated courier fee phishing domain", nowMs),
            ThreatDomainEntity("suspicious-test.safeguard.invalid", CATEGORY_SUSPICIOUS, SOURCE_BASELINE, "Controlled suspicious reputation test domain", nowMs),
            ThreatDomainEntity("bka5h-bonus.safeguard.invalid", CATEGORY_SUSPICIOUS, SOURCE_BASELINE, "Simulated lookalike leetspeak test domain", nowMs),
            // Official verified safe domains
            ThreatDomainEntity("example.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official RFC-2606 safe verification domain", nowMs),
            ThreatDomainEntity("bkash.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("nagad.com.bd", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("dutchbanglabank.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("sonalibank.com.bd", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("bracbank.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("islamibankbd.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
            ThreatDomainEntity("desco.org.bd", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified utility domain", nowMs),
            ThreatDomainEntity("pathao.com", CATEGORY_SAFE, SOURCE_BASELINE, "Official verified service domain", nowMs),
        )
    }
}
