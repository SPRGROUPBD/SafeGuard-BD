package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        ThreatDomainEntity::class,
        UserDomainRuleEntity::class,
        SenderRuleEntity::class,
        SecurityAlertEntity::class,
        SecurityMetricsEntity::class,
        SecurityPreferencesEntity::class,
        ScanSessionEntity::class,
        VulnerabilityFindingEntity::class,
    ],
    version = 4,
    exportSchema = false,
)
abstract class SafeGuardDatabase : RoomDatabase() {
    abstract fun threatDomainDao(): ThreatDomainDao
    abstract fun userDomainRuleDao(): UserDomainRuleDao
    abstract fun senderRuleDao(): SenderRuleDao
    abstract fun securityAlertDao(): SecurityAlertDao
    abstract fun securityMetricsDao(): SecurityMetricsDao
    abstract fun securityPreferencesDao(): SecurityPreferencesDao
    abstract fun auditScanDao(): AuditScanDao

    companion object {
        @Volatile
        private var INSTANCE: SafeGuardDatabase? = null

        fun getInstance(context: Context): SafeGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    SafeGuardDatabase::class.java,
                    "safeguard_security.db",
                )
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
