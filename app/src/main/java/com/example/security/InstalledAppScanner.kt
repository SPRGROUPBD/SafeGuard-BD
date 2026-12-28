package com.example.security

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.util.Locale

/**
 * Enhanced Installed App Scanner inspecting:
 * 1. AndroidManifest exported components (activities/receivers/services exposed without permission)
 * 2. Sensitive permissions & trojan/dropper combinations (SMS + Overlay + Install APKs)
 * 3. Installer source verification (Google Play / Samsung / trusted vs sideloaded/unknown)
 * 4. Expanded BD & global brand impersonation checks (bKash, Nagad, DBBL, Rocket, Upay, WhatsApp, Telegram, Imo, etc.)
 * 5. Embedded URLs inside manifest meta-data scanned via [UrlPhishingScanner]
 * 6. Security flags: FLAG_DEBUGGABLE, FLAG_ALLOW_BACKUP, hidden launcher-less apps, old targetSdk (<28)
 */
class InstalledAppScanner(
    private val context: Context,
    private val urlScanner: UrlPhishingScanner,
) {

    data class AppFinding(
        val title: String,
        val detail: String,
        val critical: Boolean,
    )

    data class AppScanReport(
        val packageName: String,
        val appLabel: String,
        val versionName: String,
        val targetSdk: Int,
        val installerPackage: String?,
        val installerDisplayName: String,
        val isSideloaded: Boolean,
        val exportedComponentCount: Int,
        val allowsBackup: Boolean,
        val threatClass: DomainThreatEngine.ThreatClass,
        val riskScore: Int,
        val flaggedUrls: List<String>,
        val findings: List<AppFinding>,
        val scannedAtMs: Long = System.currentTimeMillis(),
    ) {
        val shouldRecommendUninstall: Boolean
            get() = threatClass == DomainThreatEngine.ThreatClass.MALICIOUS ||
                threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS
    }

    fun scanSinglePackage(packageName: String): AppScanReport? {
        val pm = context.packageManager
        val pkgInfo = runCatching {
            val flags = PACKAGE_SCAN_FLAGS
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
        }.getOrNull() ?: return null
        return analyzePackageInfo(pm, pkgInfo)
    }

    fun scanAllInstalledUserApps(): List<AppScanReport> {
        val pm = context.packageManager
        val results = mutableListOf<AppScanReport>()
        for (pkgInfo in getInstalledPackagesCompat(pm)) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            if (pkgInfo.packageName == context.packageName) continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSystem) continue
            results.add(analyzePackageInfo(pm, pkgInfo))
        }
        return results.sortedWith(
            compareByDescending<AppScanReport> { it.riskScore }
                .thenBy { it.appLabel.lowercase(Locale.ROOT) },
        )
    }

    private fun analyzePackageInfo(pm: PackageManager, pkgInfo: PackageInfo): AppScanReport {
        val appInfo = pkgInfo.applicationInfo
        val pkg = pkgInfo.packageName
        val label = appInfo?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() } ?: pkg
        val version = pkgInfo.versionName ?: "1.0"
        val targetSdk = appInfo?.targetSdkVersion ?: 0
        val installer = resolveInstallerPackage(pm, pkg)
        val isSideloaded = installer == null || installer !in TRUSTED_STORES
        val installerName = formatInstallerName(installer)
        val allowsBackup = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0

        // Count exported components from Manifest
        val exportedCount =
            (pkgInfo.activities?.count { it.exported } ?: 0) +
                (pkgInfo.receivers?.count { it.exported } ?: 0) +
                (pkgInfo.services?.count { it.exported } ?: 0)

        val findings = mutableListOf<AppFinding>()
        val flaggedUrls = mutableListOf<String>()
        var score = 0

        // 1. Manifest meta-data URL scan
        val metaData = appInfo?.metaData
        if (metaData != null) {
            for (key in metaData.keySet()) {
                val rawValue = runCatching { metaData.getString(key) }.getOrNull() ?: continue
                for (url in urlScanner.extractUrlsFromText(rawValue)) {
                    val scan = urlScanner.scan(url)
                    if (scan.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
                        flaggedUrls.add(url)
                        findings += AppFinding(
                            title = "Phishing / Malware URL in Manifest",
                            detail = "${scan.normalizedDomain ?: url}: ${scan.summary}",
                            critical = true,
                        )
                        score = maxOf(score, 95)
                    } else if (scan.threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS) {
                        flaggedUrls.add(url)
                        findings += AppFinding(
                            title = "Suspicious URL in Manifest",
                            detail = "${scan.normalizedDomain ?: url}: ${scan.summary}",
                            critical = false,
                        )
                        score += 35
                    }
                }
            }
        }

        // 2. Brand Impersonation check (BD banking/MFS + global messaging)
        val labelLower = label.lowercase(Locale.ROOT)
        val pkgLower = pkg.lowercase(Locale.ROOT)
        for ((brandKeyword, officialPrefixes) in OFFICIAL_BRAND_PACKAGES) {
            val claimsBrand = labelLower.contains(brandKeyword) || pkgLower.contains(brandKeyword)
            val isOfficial = officialPrefixes.any { pkgLower.startsWith(it) }
            if (claimsBrand && !isOfficial && isSideloaded) {
                findings += AppFinding(
                    title = "Brand Impersonation ($brandKeyword)",
                    detail = "Unofficial sideloaded package '$pkg' mimics $brandKeyword.",
                    critical = true,
                )
                score += 65
            }
        }

        // 3. Sensitive permission clusters
        val perms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        val hasSms = perms.contains("android.permission.RECEIVE_SMS") || perms.contains("android.permission.READ_SMS")
        val hasOverlay = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")
        val hasInstallPackages = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
        val hasMicOrCam = perms.contains("android.permission.RECORD_AUDIO") || perms.contains("android.permission.CAMERA")
        val hasCallLog = perms.contains("android.permission.READ_CALL_LOG")

        if (isSideloaded && hasSms && (hasOverlay || hasInstallPackages)) {
            findings += AppFinding(
                title = "Bank Trojan / Dropper Permissions",
                detail = "Sideloaded app combines SMS access with Overlay or APK install permission.",
                critical = true,
            )
            score += 65
        } else if (isSideloaded && (hasSms || hasCallLog)) {
            findings += AppFinding(
                title = "Sideloaded SMS / Call Log Access",
                detail = "Installed from $installerName with sensitive message or call-log permissions.",
                critical = false,
            )
            score += 35
        } else if (isSideloaded && hasMicOrCam && hasOverlay) {
            findings += AppFinding(
                title = "Suspicious Spyware Permission Set",
                detail = "Sideloaded app requests camera/microphone together with screen overlay.",
                critical = false,
            )
            score += 30
        }

        // 4. Hidden launcher-less app with sensitive permissions
        val hasLauncher = pm.getLaunchIntentForPackage(pkg) != null
        if (!hasLauncher && (hasSms || hasMicOrCam || hasCallLog)) {
            findings += AppFinding(
                title = "Hidden App With Sensitive Access",
                detail = "No launcher icon on home screen, yet requests SMS, call log, camera, or mic.",
                critical = true,
            )
            score += 45
        }

        // 5. Manifest hardening checks
        val isDebuggable = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (isDebuggable && isSideloaded) {
            findings += AppFinding(
                title = "Debuggable Release APK",
                detail = "Sideloaded APK leaves debugging enabled.",
                critical = false,
            )
            score += 15
        }
        if (targetSdk in 1..27 && isSideloaded) {
            findings += AppFinding(
                title = "Outdated Target SDK ($targetSdk)",
                detail = "Older target SDK bypasses modern Android cleartext/permission restrictions.",
                critical = false,
            )
            score += 15
        }
        if (isSideloaded && exportedCount >= 8) {
            findings += AppFinding(
                title = "High Exported Surface ($exportedCount components)",
                detail = "Many exported activities/receivers/services exposed in AndroidManifest.",
                critical = false,
            )
            score += 10
        }

        if (isSideloaded && findings.isEmpty()) {
            findings += AppFinding(
                title = "Installed Outside Play Store",
                detail = "Installer: $installerName. No phishing or trojan signals detected.",
                critical = false,
            )
        }

        val clamped = score.coerceIn(0, 100)
        val threatClass = when {
            clamped >= 70 -> DomainThreatEngine.ThreatClass.MALICIOUS
            clamped >= 35 -> DomainThreatEngine.ThreatClass.SUSPICIOUS
            else -> DomainThreatEngine.ThreatClass.SAFE
        }

        return AppScanReport(
            packageName = pkg,
            appLabel = label,
            versionName = version,
            targetSdk = targetSdk,
            installerPackage = installer,
            installerDisplayName = installerName,
            isSideloaded = isSideloaded,
            exportedComponentCount = exportedCount,
            allowsBackup = allowsBackup,
            threatClass = threatClass,
            riskScore = clamped,
            flaggedUrls = flaggedUrls.distinct(),
            findings = findings,
        )
    }

    private fun resolveInstallerPackage(pm: PackageManager, pkg: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        }.getOrNull()
    }

    private fun formatInstallerName(installer: String?): String = when (installer) {
        "com.android.vending" -> "Google Play Store"
        "com.sec.android.app.samsungapps" -> "Galaxy Store"
        "com.amazon.venezia" -> "Amazon Appstore"
        "com.huawei.appmarket" -> "Huawei AppGallery"
        "com.android.packageinstaller", "com.google.android.packageinstaller" -> "Manual APK Installer"
        "com.android.chrome" -> "Browser Download (Chrome)"
        "org.telegram.messenger" -> "Telegram APK Download"
        "com.whatsapp" -> "WhatsApp APK Download"
        null -> "Unknown / Sideloaded"
        else -> installer
    }

    companion object {
        private const val PACKAGE_SCAN_FLAGS =
            PackageManager.GET_PERMISSIONS or
                PackageManager.GET_META_DATA or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_SERVICES

        private val TRUSTED_STORES = setOf(
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "com.amazon.venezia",
            "com.huawei.appmarket",
        )

        private val OFFICIAL_BRAND_PACKAGES = mapOf(
            "bkash" to listOf("com.bkash."),
            "nagad" to listOf("com.konasl.nagad"),
            "dbbl" to listOf("com.dbbl."),
            "rocket" to listOf("com.dbbl.mbs"),
            "upay" to listOf("com.ucb.upay"),
            "sonalibank" to listOf("com.sonali"),
            "whatsapp" to listOf("com.whatsapp"),
            "telegram" to listOf("org.telegram."),
            "imo" to listOf("com.imo.android"),
            "facebook" to listOf("com.facebook."),
        )

        fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> {
            return runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PACKAGE_SCAN_FLAGS.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledPackages(PACKAGE_SCAN_FLAGS)
                }
            }.getOrDefault(emptyList())
        }

        fun buildUninstallIntent(packageName: String): Intent {
            return Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }

        fun buildAppInfoIntent(packageName: String): Intent {
            return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
    }
}
