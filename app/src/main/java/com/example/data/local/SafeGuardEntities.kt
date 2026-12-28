package com.example.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "threat_domains",
    indices = [Index(value = ["category"])],
)
data class ThreatDomainEntity(
    @PrimaryKey val domain: String,
    val category: String, // MALICIOUS, PHISHING, SUSPICIOUS, SAFE
    val source: String,   // BUILTIN_BASELINE, CLOUD_FEED
    val note: String,
    val updatedAtMs: Long,
)

@Entity(tableName = "user_domain_rules")
data class UserDomainRuleEntity(
    @PrimaryKey val domain: String,
    val ruleType: String, // BLACKLIST, WHITELIST
    val note: String = "",
    val createdAtMs: Long = System.currentTimeMillis(),
)

/**
 * SMS Sender Blacklist / Whitelist / Spam-Feed rule entry.
 */
@Entity(
    tableName = "sender_rules",
    indices = [Index(value = ["ruleType"])],
)
data class SenderRuleEntity(
    @PrimaryKey val sender: String, // normalized phone number or lowercase sender ID
    val ruleType: String,           // BLACKLIST, WHITELIST, SPAM_FEED
    val note: String = "",
    val source: String = "USER",    // USER, CLOUD_FEED
    val createdAtMs: Long = System.currentTimeMillis(),
)

/**
 * Privacy-safe security alert log (stores ONLY flagged threats, NEVER benign SMS or safe browsing).
 */
@Entity(
    tableName = "security_alerts",
    indices = [Index(value = ["timestampMs"]), Index(value = ["alertType"])],
)
data class SecurityAlertEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val alertType: String,    // SMS_PHISHING, APP_THREAT, URL_THREAT, SPYWARE_CHECK
    val threatClass: String,  // MALICIOUS, SUSPICIOUS
    val title: String,
    val target: String,       // sender, packageName, or domain
    val detail: String,
    val riskScore: Int,
    val targetPackage: String? = null,
    val resolved: Boolean = false,
    val timestampMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "security_metrics")
data class SecurityMetricsEntity(
    @PrimaryKey val id: Int = 1,
    val smsScannedCount: Long = 0L,
    val smsThreatsCount: Long = 0L,
    val appsScannedCount: Long = 0L,
    val appsFlaggedCount: Long = 0L,
    val urlsScannedCount: Long = 0L,
    val lastSpyAuditMs: Long = 0L,
    val lastThreatDbUpdateMs: Long = 0L,
    val threatDbVersion: String = "0.0.0",
)

@Entity(tableName = "security_preferences")
data class SecurityPreferencesEntity(
    @PrimaryKey val id: Int = 1,
    val smsAutoScanEnabled: Boolean = true,
    val appAutoScanEnabled: Boolean = true,
    val autoOpenUninstallPrompt: Boolean = true,
    val historyRetentionDays: Int = 30,
    val customThreatFeedUrl: String = "",
    val smsDisclosureAccepted: Boolean = false,
)
