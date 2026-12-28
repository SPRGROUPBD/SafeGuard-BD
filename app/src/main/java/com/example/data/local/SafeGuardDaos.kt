package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ThreatDomainDao {
    @Query("SELECT * FROM threat_domains ORDER BY category ASC, domain ASC")
    fun observeAll(): Flow<List<ThreatDomainEntity>>

    @Query("SELECT * FROM threat_domains")
    suspend fun getAll(): List<ThreatDomainEntity>

    @Query("SELECT COUNT(*) FROM threat_domains")
    suspend fun count(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(domains: List<ThreatDomainEntity>)

    @Query("DELETE FROM threat_domains WHERE source = :source")
    suspend fun deleteBySource(source: String)
}

@Dao
interface UserDomainRuleDao {
    @Query("SELECT * FROM user_domain_rules ORDER BY createdAtMs DESC")
    fun observeAll(): Flow<List<UserDomainRuleEntity>>

    @Query("SELECT * FROM user_domain_rules")
    suspend fun getAll(): List<UserDomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: UserDomainRuleEntity)

    @Query("DELETE FROM user_domain_rules WHERE domain = :domain")
    suspend fun deleteByDomain(domain: String)
}

@Dao
interface SenderRuleDao {
    @Query("SELECT * FROM sender_rules ORDER BY createdAtMs DESC")
    fun observeAll(): Flow<List<SenderRuleEntity>>

    @Query("SELECT * FROM sender_rules")
    suspend fun getAll(): List<SenderRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: SenderRuleEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(rules: List<SenderRuleEntity>)

    @Query("DELETE FROM sender_rules WHERE sender = :sender")
    suspend fun deleteBySender(sender: String)

    @Query("DELETE FROM sender_rules WHERE source = :source")
    suspend fun deleteBySource(source: String)
}

@Dao
interface SecurityAlertDao {
    @Query("SELECT * FROM security_alerts ORDER BY timestampMs DESC LIMIT :limit")
    fun observeRecent(limit: Int = 200): Flow<List<SecurityAlertEntity>>

    @Query("SELECT * FROM security_alerts WHERE alertType = 'APP_THREAT' AND resolved = 0 ORDER BY timestampMs DESC LIMIT 1")
    fun observeLatestUnresolvedAppThreat(): Flow<SecurityAlertEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(alert: SecurityAlertEntity): Long

    @Query("UPDATE security_alerts SET resolved = 1 WHERE targetPackage = :packageName")
    suspend fun markPackageResolved(packageName: String)

    @Query("DELETE FROM security_alerts WHERE timestampMs < :cutoffMs")
    suspend fun deleteOlderThan(cutoffMs: Long): Int

    @Query("DELETE FROM security_alerts")
    suspend fun clearAll()
}

@Dao
interface SecurityMetricsDao {
    @Query("SELECT * FROM security_metrics WHERE id = 1")
    fun observeMetrics(): Flow<SecurityMetricsEntity?>

    @Query("SELECT * FROM security_metrics WHERE id = 1")
    suspend fun getMetrics(): SecurityMetricsEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(metrics: SecurityMetricsEntity)

    @Query(
        """
        UPDATE security_metrics SET
            smsScannedCount = smsScannedCount + :smsDelta,
            smsThreatsCount = smsThreatsCount + :smsThreatDelta,
            appsScannedCount = appsScannedCount + :appDelta,
            appsFlaggedCount = appsFlaggedCount + :appFlaggedDelta,
            urlsScannedCount = urlsScannedCount + :urlDelta
        WHERE id = 1
        """
    )
    suspend fun incrementCounters(
        smsDelta: Long = 0L,
        smsThreatDelta: Long = 0L,
        appDelta: Long = 0L,
        appFlaggedDelta: Long = 0L,
        urlDelta: Long = 0L,
    )
}

@Dao
interface SecurityPreferencesDao {
    @Query("SELECT * FROM security_preferences WHERE id = 1")
    fun observePreferences(): Flow<SecurityPreferencesEntity?>

    @Query("SELECT * FROM security_preferences WHERE id = 1")
    suspend fun getPreferences(): SecurityPreferencesEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(preferences: SecurityPreferencesEntity)
}

@Dao
interface AuditScanDao {
    @Query("SELECT * FROM audit_scans ORDER BY completedAtMs DESC LIMIT :limit")
    fun observeRecentScans(limit: Int = 100): Flow<List<ScanSessionEntity>>

    @Query("SELECT * FROM audit_scans WHERE id = :scanId LIMIT 1")
    suspend fun getScanById(scanId: Long): ScanSessionEntity?

    @Query("SELECT * FROM audit_scans WHERE scanType = :scanType AND targetName = :targetName ORDER BY completedAtMs DESC LIMIT 1")
    suspend fun getLatestScanForTarget(scanType: String, targetName: String): ScanSessionEntity?

    @Query("SELECT * FROM audit_findings WHERE scanId = :scanId ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, confidenceScore DESC")
    fun observeFindingsForScan(scanId: Long): Flow<List<VulnerabilityFindingEntity>>

    @Query("SELECT * FROM audit_findings WHERE scanId = :scanId ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, confidenceScore DESC")
    suspend fun getFindingsForScan(scanId: Long): List<VulnerabilityFindingEntity>

    @Query("SELECT * FROM audit_findings")
    fun observeAllFindings(): Flow<List<VulnerabilityFindingEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScan(scan: ScanSessionEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertFindings(findings: List<VulnerabilityFindingEntity>)

    @Query("UPDATE audit_findings SET aiNote = :aiNote WHERE id = :findingId")
    suspend fun updateFindingAiNote(findingId: Long, aiNote: String)

    @Query("UPDATE audit_scans SET aiEnriched = 1 WHERE id = :scanId")
    suspend fun markScanAiEnriched(scanId: Long)

    @Query("DELETE FROM audit_findings WHERE scanId = :scanId")
    suspend fun deleteFindingsForScan(scanId: Long)

    @Query("DELETE FROM audit_scans WHERE id = :scanId")
    suspend fun deleteScan(scanId: Long)

    @Query("DELETE FROM audit_findings")
    suspend fun clearAllFindings()

    @Query("DELETE FROM audit_scans")
    suspend fun clearAllScans()
}

