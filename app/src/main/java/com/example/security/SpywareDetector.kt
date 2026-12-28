package com.example.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager

/**
 * Performs a real on-device surveillance / spyware audit ("Nojordari Check") using Android OS APIs:
 * - Active Device Administrators (lock/wipe/monitoring privilege)
 * - Active Accessibility Services (screen reading / keylogging / gesture injection risk)
 * - Active Notification Listeners (OTP / private chat interception risk)
 * - USB Debugging (ADB) & Developer Options state
 * - Installed non-system apps with sensitive spyware permission combinations
 */
class SpywareDetector(
    private val context: Context,
) {

    enum class RiskLevel {
        CLEAR,
        ATTENTION,
        HIGH_RISK,
    }

    enum class FindingCategory {
        DEVICE_ADMIN,
        ACCESSIBILITY_SERVICE,
        NOTIFICATION_LISTENER,
        ADB_DEBUGGING,
        SPY_PERMISSIONS,
    }

    data class SurveillanceFinding(
        val id: String,
        val title: String,
        val detail: String,
        val riskLevel: RiskLevel,
        val category: FindingCategory,
        val packageName: String? = null,
    )

    data class AuditReport(
        val overallRisk: RiskLevel,
        val score: Int, // 0..100 risk score
        val deviceAdminCount: Int,
        val accessibilityCount: Int,
        val notificationListenerCount: Int,
        val adbEnabled: Boolean,
        val suspiciousAppCount: Int,
        val findings: List<SurveillanceFinding>,
        val checkedAtMs: Long = System.currentTimeMillis(),
    )

    fun runAudit(): AuditReport {
        val pm = context.packageManager
        val findings = mutableListOf<SurveillanceFinding>()
        var riskScore = 0

        // 1. Active Device Administrators
        var adminCount = 0
        runCatching {
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            val admins = dpm?.activeAdmins.orEmpty()
            for (admin in admins) {
                val pkg = admin.packageName
                if (pkg == context.packageName || isSystemApp(pm, pkg)) continue
                adminCount++
                val label = appLabel(pm, pkg)
                findings += SurveillanceFinding(
                    id = "admin_$pkg",
                    title = "Device Admin: $label",
                    detail = "$pkg holds Device Administrator privileges (can lock/wipe device or monitor policy).",
                    riskLevel = RiskLevel.HIGH_RISK,
                    category = FindingCategory.DEVICE_ADMIN,
                    packageName = pkg,
                )
                riskScore += 30
            }
        }

        // 2. Active Accessibility Services
        var accessibilityCount = 0
        runCatching {
            val am = context.getSystemService(AccessibilityManager::class.java)
            val enabled = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).orEmpty()
            val seen = mutableSetOf<String>()
            for (info in enabled) {
                val pkg = info.resolveInfo?.serviceInfo?.packageName ?: continue
                if (pkg == context.packageName || isSystemApp(pm, pkg) || !seen.add(pkg)) continue
                accessibilityCount++
                val label = appLabel(pm, pkg)
                findings += SurveillanceFinding(
                    id = "a11y_$pkg",
                    title = "Screen Reader / Accessibility: $label",
                    detail = "$pkg can read screen content and interact with other apps (OTP/banking risk if untrusted).",
                    riskLevel = RiskLevel.HIGH_RISK,
                    category = FindingCategory.ACCESSIBILITY_SERVICE,
                    packageName = pkg,
                )
                riskScore += 30
            }
        }

        // 3. Active Notification Listeners
        var listenerCount = 0
        runCatching {
            val flat = Settings.Secure.getString(
                context.contentResolver,
                "enabled_notification_listeners",
            ).orEmpty()
            val seen = mutableSetOf<String>()
            flat.split(':').filter { it.isNotBlank() }.forEach { entry ->
                val pkg = entry.substringBefore('/')
                if (pkg.isBlank() || pkg == context.packageName || isSystemApp(pm, pkg) || !seen.add(pkg)) return@forEach
                listenerCount++
                val label = appLabel(pm, pkg)
                findings += SurveillanceFinding(
                    id = "notif_$pkg",
                    title = "Notification Reader: $label",
                    detail = "$pkg can read all incoming notifications including SMS OTPs and private messages.",
                    riskLevel = RiskLevel.ATTENTION,
                    category = FindingCategory.NOTIFICATION_LISTENER,
                    packageName = pkg,
                )
                riskScore += 20
            }
        }

        // 4. ADB / USB Debugging indicator
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        if (adbEnabled) {
            findings += SurveillanceFinding(
                id = "adb_enabled",
                title = "USB Debugging (ADB) Enabled",
                detail = "ADB allows connected computers to inspect device state or install apps without prompts.",
                riskLevel = RiskLevel.ATTENTION,
                category = FindingCategory.ADB_DEBUGGING,
            )
            riskScore += 15
        }

        // 5. Third-party apps with spyware permission clusters
        var suspiciousApps = 0
        val packages = InstalledAppScanner.getInstalledPackagesCompat(pm)
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == context.packageName || isSystemApp(appInfo)) continue
            val requested = pkgInfo.requestedPermissions?.toSet().orEmpty()
            val highRiskHits = SPY_PERMISSIONS.filter { requested.contains(it) }
            val hasCameraOrMic = requested.contains("android.permission.CAMERA") ||
                requested.contains("android.permission.RECORD_AUDIO")
            val hasSmsOrCalls = requested.contains("android.permission.READ_SMS") ||
                requested.contains("android.permission.READ_CALL_LOG")
            val hasBgLocation = requested.contains("android.permission.ACCESS_BACKGROUND_LOCATION")

            if (highRiskHits.size >= 4 || (hasCameraOrMic && hasSmsOrCalls) || (hasBgLocation && hasSmsOrCalls)) {
                suspiciousApps++
                val label = appLabel(pm, pkg)
                val shortList = highRiskHits.take(4).joinToString(", ") { it.substringAfterLast('.') }
                findings += SurveillanceFinding(
                    id = "perm_$pkg",
                    title = "High Surveillance Access: $label",
                    detail = "Requests $shortList${if (highRiskHits.size > 4) " (+${highRiskHits.size - 4} more)" else ""}. Review if you trust this app.",
                    riskLevel = if (hasSmsOrCalls && hasCameraOrMic) RiskLevel.HIGH_RISK else RiskLevel.ATTENTION,
                    category = FindingCategory.SPY_PERMISSIONS,
                    packageName = pkg,
                )
                riskScore += if (hasSmsOrCalls && hasCameraOrMic) 25 else 12
            }
        }

        val clamped = riskScore.coerceIn(0, 100)
        val overall = when {
            findings.any { it.riskLevel == RiskLevel.HIGH_RISK } || clamped >= 50 -> RiskLevel.HIGH_RISK
            findings.isNotEmpty() || clamped >= 15 -> RiskLevel.ATTENTION
            else -> RiskLevel.CLEAR
        }

        return AuditReport(
            overallRisk = overall,
            score = clamped,
            deviceAdminCount = adminCount,
            accessibilityCount = accessibilityCount,
            notificationListenerCount = listenerCount,
            adbEnabled = adbEnabled,
            suspiciousAppCount = suspiciousApps,
            findings = findings.sortedByDescending { it.riskLevel.ordinal },
        )
    }

    private fun isSystemApp(pm: PackageManager, pkg: String): Boolean {
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
        }.getOrNull() ?: return false
        return isSystemApp(info)
    }

    private fun isSystemApp(info: ApplicationInfo): Boolean {
        return (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
    }

    private fun appLabel(pm: PackageManager, pkg: String): String {
        return runCatching {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            pm.getApplicationLabel(info).toString()
        }.getOrDefault(pkg)
    }

    companion object {
        private val SPY_PERMISSIONS = listOf(
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES",
        )
    }
}
