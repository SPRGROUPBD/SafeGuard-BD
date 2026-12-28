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
 * Real-time & on-demand Installed App Scanner.
 *
 * Inspects non-system apps for:
 * - Embedded phishing/malicious URLs in AndroidManifest meta-data strings
 * - Brand/banking impersonation (fake bKash, Nagad, DBBL, Rocket, etc.)
 * - Sideloaded / unknown install source combined with sensitive permissions
 * - Hidden (no launcher icon) apps requesting SMS / Camera / Mic / Location
 * - High-risk permission clusters (SMS + Overlay + Install APKs)
 *
 * Android OS constraint: silent background uninstall is prohibited for standard apps;
 * [buildUninstallIntent] opens Android's official Uninstall confirmation dialog immediately.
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
        val installerPackage: String?,
        val isSideloaded: Boolean,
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
            val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA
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
        val installer = resolveInstallerPackage(pm, pkg)
        val isSideloaded = installer == null || installer !in TRUSTED_STORES

        val findings = mutableListOf<AppFinding>()
        val flaggedUrls = mutableListOf<String>()
        var score = 0

        // 1. Scan manifest meta-data values for phishing / malware URLs
        val metaData = appInfo?.metaData
        if (metaData != null) {
            for (key in metaData.keySet()) {
                val rawValue = runCatching { metaData.getString(key) }.getOrNull() ?: continue
                val urls = urlScanner.extractUrlsFromText(rawValue)
                for (url in urls) {
                    val scan = urlScanner.scan(url)
                    if (scan.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
                        flaggedUrls.add(url)
                        findings += AppFinding(
                            title = "Phishing / Malware URL in App Metadata",
                            detail = "${scan.normalizedDomain ?: url}: ${scan.summary}",
                            critical = true,
                        )
                        score = maxOf(score, 95)
                    } else if (scan.threatClass == DomainThreatEngine.ThreatClass.SUSPICIOUS) {
                        flaggedUrls.add(url)
                        findings += AppFinding(
                            title = "Suspicious URL in App Metadata",
                            detail = "${scan.normalizedDomain ?: url}: ${scan.summary}",
                            critical = false,
                        )
                        score += 35
                    }
                }
            }
        }

        // 2. Check package name / label for brand impersonation from non-official packages
        val labelLower = label.lowercase(Locale.ROOT)
        val pkgLower = pkg.lowercase(Locale.ROOT)
        for ((brandKeyword, officialPrefixes) in OFFICIAL_BRAND_PACKAGES) {
            val claimsBrand = labelLower.contains(brandKeyword) || pkgLower.contains(brandKeyword)
            val isOfficial = officialPrefixes.any { pkgLower.startsWith(it) }
            if (claimsBrand && !isOfficial && isSideloaded) {
                findings += AppFinding(
                    title = "Possible Brand Impersonation ($brandKeyword)",
                    detail = "Sideloaded app mimics $brandKeyword using unofficial package '$pkg'.",
                    critical = true,
                )
                score += 60
            }
        }

        // 3. Check sensitive permission risk
        val perms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        val hasSms = perms.contains("android.permission.RECEIVE_SMS") || perms.contains("android.permission.READ_SMS")
        val hasOverlay = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")
        val hasInstallPackages = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
        val hasMicOrCam = perms.contains("android.permission.RECORD_AUDIO") || perms.contains("android.permission.CAMERA")
        val hasCallLog = perms.contains("android.permission.READ_CALL_LOG")

        if (isSideloaded && hasSms && (hasOverlay || hasInstallPackages)) {
            findings += AppFinding(
                title = "Bank Trojan / Dropper Permission Pattern",
                detail = "Sideloaded app requests SMS + overlay/APK-install privileges.",
                critical = true,
            )
            score += 65
        } else if (isSideloaded && (hasSms || hasCallLog)) {
            findings += AppFinding(
                title = "Sideloaded App Reads SMS / Calls",
                detail = "Installed outside trusted stores with sensitive SMS or call log access.",
                critical = false,
            )
            score += 35
        } else if (isSideloaded && hasMicOrCam && hasOverlay) {
            findings += AppFinding(
                title = "Suspicious Sideloaded Spy Permissions",
                detail = "Requests microphone/camera alongside screen overlay.",
                critical = false,
            )
            score += 30
        }

        // 4. Hidden launcher-less app with sensitive permissions
        val hasLauncher = pm.getLaunchIntentForPackage(pkg) != null
        if (!hasLauncher && (hasSms || hasMicOrCam || hasCallLog)) {
            findings += AppFinding(
                title = "Hidden App With Sensitive Access",
                detail = "No home-screen launcher icon, yet requests SMS, call log, camera, or mic.",
                critical = true,
            )
            score += 45
        }

        // 5. Debuggable release APK flag (rare in legitimate Play Store releases)
        val isDebuggable = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (isDebuggable && isSideloaded) {
            findings += AppFinding(
                title = "Debuggable Sideloaded Build",
                detail = "App allows external debugging inspection; verify developer trust.",
                critical = false,
            )
            score += 15
        }

        // 6. Informational sideload note
        if (isSideloaded && findings.isEmpty()) {
            findings += AppFinding(
                title = "Installed Outside Play Store",
                detail = "Installer: ${installer ?: "Unknown / manual APK"}. No malicious indicators found.",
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
            installerPackage = installer,
            isSideloaded = isSideloaded,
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

    companion object {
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
            "sonalibank" to listOf("com.sonali"),
        )

        fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> {
            val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA
            return runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledPackages(flags)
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
