package com.example.audit

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.net.Uri
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Real static analyzer for Android APK files (selected via zero-permission SAF picker)
 * and already-installed device packages.
 *
 * Security hygiene:
 * - Copies picked APK URIs to a temporary file inside cacheDir (size-capped to 120 MB)
 * - Always overwrites and deletes temporary APK copies in `finally`
 * - Installed apps are read directly via PackageManager + read-only sourceDir zip scan
 * - Never executes, installs, or dynamically loads any code from inspected APKs
 */
class ApkSecurityAnalyzer(private val context: Context) {

    data class InstalledAppSummary(
        val packageName: String,
        val appLabel: String,
        val versionName: String,
        val minSdk: Int,
        val targetSdk: Int,
        val isSystemApp: Boolean,
        val isSideloaded: Boolean,
        val installerName: String,
        val apkSizeBytes: Long,
        val lastUpdateTimeMs: Long,
        val apkPath: String?,
        val exportedActivityCount: Int,
        val highRiskPermissionCount: Int,
        val isDebuggable: Boolean,
    )

    data class PermissionDetail(
        val name: String,
        val shortName: String,
        val protectionLevel: String,
        val category: String,
        val isDangerous: Boolean,
        val isHighRisk: Boolean,
        val isGranted: Boolean?,
    )

    enum class ComponentType(val label: String, val xmlTag: String) {
        ACTIVITY("Activity", "activity"),
        SERVICE("Service", "service"),
        RECEIVER("Receiver", "receiver"),
        PROVIDER("Provider", "provider"),
    }

    data class ExportedComponentDetail(
        val name: String,
        val shortName: String,
        val type: ComponentType,
        val exported: Boolean,
        val permission: String?,
        val isGuarded: Boolean,
        val isLauncher: Boolean,
    )

    data class ApkManifestInspection(
        val sourceLabel: String,
        val isInstalledApp: Boolean,
        val packageName: String,
        val appLabel: String,
        val versionName: String,
        val versionCode: Long,
        val minSdk: Int,
        val targetSdk: Int,
        val isDebuggable: Boolean,
        val allowsBackup: Boolean,
        val usesCleartextTraffic: Boolean,
        val isTestOnly: Boolean,
        val extractNativeLibs: Boolean,
        val installerName: String,
        val isSideloaded: Boolean,
        val apkSizeBytes: Long,
        val signingSubject: String,
        val isDebugSigned: Boolean,
        val hasNetworkSecurityConfig: Boolean,
        val permissions: List<PermissionDetail>,
        val exportedComponents: List<ExportedComponentDetail>,
        val totalActivities: Int,
        val totalServices: Int,
        val totalReceivers: Int,
        val totalProviders: Int,
        val rawManifestXmlPreview: String,
    ) {
        val exportedActivities: List<ExportedComponentDetail>
            get() = exportedComponents.filter { it.type == ComponentType.ACTIVITY }

        val exposedExportedCount: Int
            get() = exportedComponents.count { !it.isGuarded && !it.isLauncher }

        val highRiskPermissionCount: Int
            get() = permissions.count { it.isHighRisk }

        val dangerousPermissionCount: Int
            get() = permissions.count { it.isDangerous }
    }

    data class ApkDetailedAnalysis(
        val output: AuditAnalysisOutput,
        val inspection: ApkManifestInspection,
    )

    /**
     * Lists installed applications on the device so users can audit previously installed apps.
     */
    fun loadInstalledApps(includeSystemApps: Boolean = false): List<InstalledAppSummary> {
        val pm = context.packageManager
        val flags = manifestFlags(includeSigning = false)
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }
        }.getOrDefault(emptyList())

        return packages.mapNotNull { pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (!includeSystemApps && isSystem) return@mapNotNull null

            val pkgName = pkgInfo.packageName ?: return@mapNotNull null
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                .getOrNull()
                ?.takeIf { it.isNotBlank() } ?: pkgName
            val installer = resolveInstallerPackage(pm, pkgName)
            val isSideloaded = !isSystem && (installer == null || installer !in TRUSTED_STORES)
            val sizeBytes = appInfo.sourceDir?.let { path ->
                runCatching { File(path).length() }.getOrDefault(0L)
            } ?: 0L
            val exportedActivities = pkgInfo.activities?.count { it.exported } ?: 0
            val highRiskPerms = pkgInfo.requestedPermissions
                ?.count { it in HIGH_RISK_PERMISSIONS } ?: 0

            InstalledAppSummary(
                packageName = pkgName,
                appLabel = label,
                versionName = pkgInfo.versionName ?: "?",
                minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo.minSdkVersion else 0,
                targetSdk = appInfo.targetSdkVersion,
                isSystemApp = isSystem,
                isSideloaded = isSideloaded,
                installerName = if (isSystem) "System Pre-installed" else formatInstallerName(installer),
                apkSizeBytes = sizeBytes,
                lastUpdateTimeMs = pkgInfo.lastUpdateTime,
                apkPath = appInfo.sourceDir,
                exportedActivityCount = exportedActivities,
                highRiskPermissionCount = highRiskPerms,
                isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            )
        }.sortedWith(
            compareBy<InstalledAppSummary> { it.isSystemApp }
                .thenByDescending { it.isSideloaded }
                .thenByDescending { it.highRiskPermissionCount }
                .thenBy { it.appLabel.lowercase(Locale.ROOT) },
        )
    }

    /**
     * Deep static audit of an already-installed application package.
     */
    fun analyzeInstalledPackageDetailed(
        packageName: String,
        onProgress: (String) -> Unit = {},
    ): ApkDetailedAnalysis {
        val startedAt = System.currentTimeMillis()
        val pm = context.packageManager
        val findings = mutableListOf<AuditFindingDraft>()

        onProgress("Reading AndroidManifest.xml metadata for $packageName…")
        val flags = manifestFlags(includeSigning = true)
        val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, flags)
        }

        val appInfo = pkgInfo.applicationInfo
            ?: throw IllegalStateException("ApplicationInfo unavailable for $packageName")
        val appLabel = runCatching { pm.getApplicationLabel(appInfo).toString() }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: packageName
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val installer = resolveInstallerPackage(pm, packageName)
        val isSideloaded = !isSystem && (installer == null || installer !in TRUSTED_STORES)
        val installerName = if (isSystem) "System Pre-installed" else formatInstallerName(installer)
        val sourceFile = appInfo.sourceDir?.let { File(it) }?.takeIf { it.exists() && it.canRead() }
        val apkSizeBytes = sourceFile?.length() ?: 0L

        val launcherClass = runCatching {
            pm.getLaunchIntentForPackage(packageName)?.component?.className
        }.getOrNull()

        val signingResult = analyzePackageInfo(
            pkgInfo = pkgInfo,
            fileName = packageName,
            findings = findings,
        )

        val hasNetworkSecConfig = if (sourceFile != null) {
            onProgress("Scanning APK archive for secrets, URLs & network config…")
            inspectZipContents(sourceFile, packageName, findings)
        } else {
            false
        }

        val inspection = buildManifestInspection(
            sourceLabel = packageName,
            isInstalledApp = true,
            pkgInfo = pkgInfo,
            appLabel = appLabel,
            installerName = installerName,
            isSideloaded = isSideloaded,
            apkSizeBytes = apkSizeBytes,
            launcherClassName = launcherClass,
            signingSubject = signingResult.subject,
            isDebugSigned = signingResult.isDebugSigned,
            hasNetworkSecurityConfig = hasNetworkSecConfig,
            pm = pm,
        )

        val detail = buildString {
            append("Installed · $appLabel · v${inspection.versionName}")
            append(" · targetSdk ${inspection.targetSdk} / minSdk ${inspection.minSdk}")
            append(" · ${inspection.exportedActivities.size} exported activity")
        }

        val output = AuditAnalysisOutput(
            scanType = AuditScanType.APK_FILE,
            targetName = packageName,
            targetDetail = detail,
            findings = AuditScoring.deduplicate(findings),
            engineVersion = ENGINE_VERSION,
            startedAtMs = startedAt,
            completedAtMs = System.currentTimeMillis(),
        )
        return ApkDetailedAnalysis(output = output, inspection = inspection)
    }

    fun analyzeApkUri(
        uri: Uri,
        displayName: String,
        onProgress: (String) -> Unit = {},
    ): AuditAnalysisOutput = analyzeApkUriDetailed(uri, displayName, onProgress).output

    @Suppress("DEPRECATION")
    fun analyzeApkUriDetailed(
        uri: Uri,
        displayName: String,
        onProgress: (String) -> Unit = {},
    ): ApkDetailedAnalysis {
        val startedAt = System.currentTimeMillis()
        val tempFile = File(context.cacheDir, "safeguard_tmp_${System.nanoTime()}.apk")
        val findings = mutableListOf<AuditFindingDraft>()

        return try {
            onProgress("Copying APK to isolated temp cache…")
            var totalBytes = 0L
            context.contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(8192)
                FileOutputStream(tempFile).use { output ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        totalBytes += read
                        if (totalBytes > MAX_APK_BYTES) {
                            throw IllegalArgumentException("APK exceeds maximum static scan size (120 MB).")
                        }
                        output.write(buffer, 0, read)
                    }
                }
            } ?: throw IllegalStateException("Could not open selected APK stream.")

            onProgress("Parsing AndroidManifest.xml & signing certificates…")
            val flags = manifestFlags(includeSigning = true)
            val pkgInfo = context.packageManager.getPackageArchiveInfo(tempFile.absolutePath, flags)
            var signingResult = SigningInfoSummary(subject = "Unavailable", isDebugSigned = false)

            val appLabel = if (pkgInfo != null) {
                pkgInfo.applicationInfo?.sourceDir = tempFile.absolutePath
                pkgInfo.applicationInfo?.publicSourceDir = tempFile.absolutePath
                signingResult = analyzePackageInfo(pkgInfo, displayName, findings)
                pkgInfo.applicationInfo?.let {
                    runCatching { context.packageManager.getApplicationLabel(it).toString() }.getOrNull()
                }?.takeIf { it.isNotBlank() } ?: pkgInfo.packageName ?: displayName
            } else {
                findings += AuditFindingDraft(
                    ruleId = "APK_PARSE_FAILED",
                    titleEn = "Unable to parse AndroidManifest from APK",
                    titleBn = "APK থেকে AndroidManifest পার্স করা যায়নি",
                    descriptionEn = "PackageManager could not read manifest metadata from this archive. It may be corrupted, split-APK, or not a valid Android APK.",
                    descriptionBn = "এই ফাইল থেকে ম্যানিফেস্ট তথ্য পড়া যায়নি। এটি করাপ্টেড, স্প্লিট APK, অথবা অবৈধ APK হতে পারে।",
                    severity = AuditSeverity.INFORMATIONAL,
                    affectedFile = displayName,
                    location = "AndroidManifest.xml",
                    evidence = "getPackageArchiveInfo returned null",
                    impactEn = "Manual inspection with apktool/jadx recommended.",
                    impactBn = "ম্যানুয়ালি apktool/jadx দিয়ে পরীক্ষা করার পরামর্শ দেওয়া হচ্ছে।",
                    confidenceScore = 80,
                    confirmed = true,
                    falsePositiveNoteEn = "Split APKs (.apks/.xapk) require base APK extraction first.",
                    falsePositiveNoteBn = "স্প্লিট APK (.apks/.xapk) স্ক্যান করতে বেস APK আলাদা করতে হয়।",
                    owaspCategory = "OWASP MASVS-CODE",
                    cweId = "CWE-20",
                    remediationEn = "Upload a standalone signed .apk file (base APK).",
                    remediationBn = "একক সাইন করা .apk ফাইল আপলোড করুন।",
                    secureCodeExample = "// Build standalone APK: ./gradlew assembleRelease",
                )
                displayName
            }

            onProgress("Scanning readable APK entries for secrets & cleartext URLs…")
            val hasNetworkSecConfig = inspectZipContents(tempFile, displayName, findings)

            val inspection = if (pkgInfo != null) {
                buildManifestInspection(
                    sourceLabel = displayName,
                    isInstalledApp = false,
                    pkgInfo = pkgInfo,
                    appLabel = appLabel,
                    installerName = "Local APK File",
                    isSideloaded = true,
                    apkSizeBytes = totalBytes,
                    launcherClassName = null,
                    signingSubject = signingResult.subject,
                    isDebugSigned = signingResult.isDebugSigned,
                    hasNetworkSecurityConfig = hasNetworkSecConfig,
                    pm = context.packageManager,
                )
            } else {
                ApkManifestInspection(
                    sourceLabel = displayName,
                    isInstalledApp = false,
                    packageName = displayName,
                    appLabel = displayName,
                    versionName = "?",
                    versionCode = 0L,
                    minSdk = 0,
                    targetSdk = 0,
                    isDebuggable = false,
                    allowsBackup = false,
                    usesCleartextTraffic = false,
                    isTestOnly = false,
                    extractNativeLibs = false,
                    installerName = "Local APK File",
                    isSideloaded = true,
                    apkSizeBytes = totalBytes,
                    signingSubject = "Unreadable",
                    isDebugSigned = false,
                    hasNetworkSecurityConfig = hasNetworkSecConfig,
                    permissions = emptyList(),
                    exportedComponents = emptyList(),
                    totalActivities = 0,
                    totalServices = 0,
                    totalReceivers = 0,
                    totalProviders = 0,
                    rawManifestXmlPreview = "<!-- Could not parse binary AndroidManifest.xml from $displayName -->",
                )
            }

            val targetLabel = pkgInfo?.packageName ?: displayName
            val detail = buildString {
                append(displayName)
                if (pkgInfo != null) {
                    append(" · v${inspection.versionName}")
                    append(" · targetSdk ${inspection.targetSdk} / minSdk ${inspection.minSdk}")
                }
            }

            val output = AuditAnalysisOutput(
                scanType = AuditScanType.APK_FILE,
                targetName = targetLabel,
                targetDetail = detail,
                findings = AuditScoring.deduplicate(findings),
                engineVersion = ENGINE_VERSION,
                startedAtMs = startedAt,
                completedAtMs = System.currentTimeMillis(),
            )
            ApkDetailedAnalysis(output = output, inspection = inspection)
        } finally {
            runCatching {
                if (tempFile.exists()) {
                    tempFile.writeBytes(ByteArray(0))
                    tempFile.delete()
                }
            }
        }
    }

    private data class SigningInfoSummary(
        val subject: String,
        val isDebugSigned: Boolean,
    )

    private fun buildManifestInspection(
        sourceLabel: String,
        isInstalledApp: Boolean,
        pkgInfo: PackageInfo,
        appLabel: String,
        installerName: String,
        isSideloaded: Boolean,
        apkSizeBytes: Long,
        launcherClassName: String?,
        signingSubject: String,
        isDebugSigned: Boolean,
        hasNetworkSecurityConfig: Boolean,
        pm: PackageManager,
    ): ApkManifestInspection {
        val appInfo = pkgInfo.applicationInfo
        val flags = appInfo?.flags ?: 0
        val requestedPerms = pkgInfo.requestedPermissions.orEmpty()
        val requestedFlags = pkgInfo.requestedPermissionsFlags ?: IntArray(0)

        val permissionDetails = requestedPerms.mapIndexed { idx, permName ->
            val info = runCatching { pm.getPermissionInfo(permName, 0) }.getOrNull()
            val protectionRaw = if (info != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.protection else @Suppress("DEPRECATION") (info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE)
            } else {
                PermissionInfo.PROTECTION_NORMAL
            }
            val granted = if (isInstalledApp && idx < requestedFlags.size) {
                (requestedFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            } else {
                null
            }
            classifyPermission(permName, protectionRaw, granted)
        }.sortedWith(
            compareByDescending<PermissionDetail> { it.isHighRisk }
                .thenByDescending { it.isDangerous }
                .thenBy { it.shortName.lowercase(Locale.ROOT) },
        )

        val exported = mutableListOf<ExportedComponentDetail>()
        pkgInfo.activities?.filter { it.exported }?.forEach { act ->
            exported += ExportedComponentDetail(
                name = act.name,
                shortName = act.name.substringAfterLast('.'),
                type = ComponentType.ACTIVITY,
                exported = true,
                permission = act.permission?.takeIf { it.isNotBlank() },
                isGuarded = !act.permission.isNullOrBlank(),
                isLauncher = launcherClassName != null && act.name == launcherClassName,
            )
        }
        pkgInfo.services?.filter { it.exported }?.forEach { svc ->
            exported += ExportedComponentDetail(
                name = svc.name,
                shortName = svc.name.substringAfterLast('.'),
                type = ComponentType.SERVICE,
                exported = true,
                permission = svc.permission?.takeIf { it.isNotBlank() },
                isGuarded = !svc.permission.isNullOrBlank(),
                isLauncher = false,
            )
        }
        pkgInfo.receivers?.filter { it.exported }?.forEach { rcv ->
            exported += ExportedComponentDetail(
                name = rcv.name,
                shortName = rcv.name.substringAfterLast('.'),
                type = ComponentType.RECEIVER,
                exported = true,
                permission = rcv.permission?.takeIf { it.isNotBlank() },
                isGuarded = !rcv.permission.isNullOrBlank(),
                isLauncher = false,
            )
        }
        pkgInfo.providers?.filter { it.exported }?.forEach { prov ->
            val guard = listOfNotNull(
                prov.readPermission?.takeIf { it.isNotBlank() },
                prov.writePermission?.takeIf { it.isNotBlank() },
            ).joinToString(" / ").ifBlank { null }
            exported += ExportedComponentDetail(
                name = prov.name,
                shortName = prov.name.substringAfterLast('.'),
                type = ComponentType.PROVIDER,
                exported = true,
                permission = guard,
                isGuarded = guard != null,
                isLauncher = false,
            )
        }

        val sortedExported = exported.sortedWith(
            compareBy<ExportedComponentDetail> { it.isGuarded || it.isLauncher }
                .thenBy { it.type.ordinal }
                .thenBy { it.shortName.lowercase(Locale.ROOT) },
        )

        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }

        val draft = ApkManifestInspection(
            sourceLabel = sourceLabel,
            isInstalledApp = isInstalledApp,
            packageName = pkgInfo.packageName ?: sourceLabel,
            appLabel = appLabel,
            versionName = pkgInfo.versionName ?: "?",
            versionCode = versionCode,
            minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo?.minSdkVersion ?: 0 else 0,
            targetSdk = appInfo?.targetSdkVersion ?: 0,
            isDebuggable = (flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            allowsBackup = (flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0,
            usesCleartextTraffic = (flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0,
            isTestOnly = (flags and ApplicationInfo.FLAG_TEST_ONLY) != 0,
            extractNativeLibs = (flags and ApplicationInfo.FLAG_EXTRACT_NATIVE_LIBS) != 0,
            installerName = installerName,
            isSideloaded = isSideloaded,
            apkSizeBytes = apkSizeBytes,
            signingSubject = signingSubject,
            isDebugSigned = isDebugSigned,
            hasNetworkSecurityConfig = hasNetworkSecurityConfig,
            permissions = permissionDetails,
            exportedComponents = sortedExported,
            totalActivities = pkgInfo.activities?.size ?: 0,
            totalServices = pkgInfo.services?.size ?: 0,
            totalReceivers = pkgInfo.receivers?.size ?: 0,
            totalProviders = pkgInfo.providers?.size ?: 0,
            rawManifestXmlPreview = "",
        )

        return draft.copy(rawManifestXmlPreview = buildReconstructedManifestXml(draft))
    }

    @Suppress("DEPRECATION")
    private fun analyzePackageInfo(
        pkgInfo: PackageInfo,
        fileName: String,
        findings: MutableList<AuditFindingDraft>,
    ): SigningInfoSummary {
        val appInfo = pkgInfo.applicationInfo ?: return SigningInfoSummary("Unavailable", false)
        val pkgName = pkgInfo.packageName ?: fileName

        // 1. Debuggable flag
        if ((appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            findings += AuditFindingDraft(
                ruleId = "APK_DEBUGGABLE",
                titleEn = "Application is Debuggable (android:debuggable=true)",
                titleBn = "অ্যাপটি ডিবাগেবল অবস্থায় আছে (android:debuggable=true)",
                descriptionEn = "Debug mode allows attaching a debugger (jdb/Frida) to inspect runtime memory, bypass checks, and read private app data.",
                descriptionBn = "ডিবাগ মোড চালু থাকলে ডিবাগার সংযুক্ত করে মেমরি পড়া, নিরাপত্তা চেক বাইপাস এবং ব্যক্তিগত ডেটা বের করা সম্ভব।",
                severity = AuditSeverity.CRITICAL,
                affectedFile = fileName,
                location = "AndroidManifest.xml → <application>",
                evidence = "FLAG_DEBUGGABLE is enabled on $pkgName",
                impactEn = "Full runtime compromise on physical devices or emulators.",
                impactBn = "ফোন বা ইমুলেটরে অ্যাপের সম্পূর্ণ ডেটা ও লজিক ঝুঁকিতে পড়ে।",
                confidenceScore = 100,
                confirmed = true,
                falsePositiveNoteEn = "Acceptable only in local development builds, never in production.",
                falsePositiveNoteBn = "শুধু ডেভেলপমেন্ট বিল্ডে ঠিক আছে, প্রোডাকশনে কখনো নয়।",
                owaspCategory = "OWASP MASVS-RESILIENCE / M7",
                cweId = "CWE-489",
                remediationEn = "Disable debuggable in release buildType before distributing.",
                remediationBn = "রিলিজ বিল্ডে অবশ্যই debuggable বন্ধ রাখুন।",
                secureCodeExample = "buildTypes { release { isDebuggable = false } }",
            )
        }

        // 2. Cleartext traffic flag
        if ((appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0) {
            findings += AuditFindingDraft(
                ruleId = "APK_CLEARTEXT_FLAG",
                titleEn = "Cleartext HTTP Traffic Allowed (usesCleartextTraffic=true)",
                titleBn = "ক্লিয়ারটেক্সট HTTP ট্রাফিক অনুমোদিত (usesCleartextTraffic=true)",
                descriptionEn = "The manifest permits unencrypted HTTP requests, exposing API calls and credentials to network interception.",
                descriptionBn = "ম্যানিফেস্টে আনএনক্রিপ্টেড HTTP রিকোয়েস্ট অনুমোদিত, যা MITM আক্রমণের ঝুঁকি বাড়ায়।",
                severity = AuditSeverity.HIGH,
                affectedFile = fileName,
                location = "AndroidManifest.xml → android:usesCleartextTraffic",
                evidence = "FLAG_USES_CLEARTEXT_TRAFFIC is enabled on $pkgName",
                impactEn = "Traffic interception or response tampering on public Wi-Fi.",
                impactBn = "পাবলিক Wi-Fi-তে ট্রাফিক পড়া বা পরিবর্তন করা সম্ভব।",
                confidenceScore = 96,
                confirmed = true,
                falsePositiveNoteEn = "Verify whether network_security_config restricts cleartext to localhost only.",
                falsePositiveNoteBn = "শুধু localhost-এ সীমাবদ্ধ কি না তা যাচাই করুন।",
                owaspCategory = "OWASP MASVS-NETWORK / M5",
                cweId = "CWE-319",
                remediationEn = "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS.",
                remediationBn = "android:usesCleartextTraffic=\"false\" সেট করে HTTPS বাধ্যতামূলক করুন।",
                secureCodeExample = "<application android:usesCleartextTraffic=\"false\" ... />",
            )
        }

        // 3. AllowBackup flag
        if ((appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0) {
            findings += AuditFindingDraft(
                ruleId = "APK_ALLOW_BACKUP",
                titleEn = "ADB / Cloud Backup Enabled (allowBackup=true)",
                titleBn = "অ্যাপ ব্যাকআপ চালু আছে (allowBackup=true)",
                descriptionEn = "Sensitive local SharedPreferences, databases, or tokens may be included in device/cloud backups.",
                descriptionBn = "সংবেদনশীল লোকাল ডেটাবেস, টোকেন বা প্রিফারেন্স ব্যাকআপে চলে যাওয়ার ঝুঁকি রয়েছে।",
                severity = AuditSeverity.MEDIUM,
                affectedFile = fileName,
                location = "AndroidManifest.xml → android:allowBackup",
                evidence = "FLAG_ALLOW_BACKUP set on $pkgName",
                impactEn = "Attackers with physical/backup access may extract unencrypted app files.",
                impactBn = "ব্যাকআপ অ্যাক্সেস পেলে এনক্রিপশনবিহীন ফাইল পড়া যেতে পারে।",
                confidenceScore = 95,
                confirmed = true,
                falsePositiveNoteEn = "If strict data_extraction_rules.xml excludes secrets, risk is reduced.",
                falsePositiveNoteBn = "data_extraction_rules.xml দিয়ে গোপন ফাইল বাদ দিলে ঝুঁকি কমে।",
                owaspCategory = "OWASP MASVS-STORAGE / M9",
                cweId = "CWE-921",
                remediationEn = "Set android:allowBackup=\"false\" or exclude sensitive directories in data_extraction_rules.xml.",
                remediationBn = "android:allowBackup=\"false\" সেট করুন অথবা সংবেদনশীল ফাইল বাদ দিন।",
                secureCodeExample = "<application android:allowBackup=\"false\" ... />",
            )
        }

        // 4. Outdated targetSdk
        if (appInfo.targetSdkVersion in 1..30) {
            findings += AuditFindingDraft(
                ruleId = "APK_OUTDATED_SDK",
                titleEn = "Outdated targetSdkVersion (${appInfo.targetSdkVersion})",
                titleBn = "পুরনো targetSdkVersion (${appInfo.targetSdkVersion})",
                descriptionEn = "Older targetSdk versions miss modern Android security enforcement such as explicit exported flags and scoped storage protections.",
                descriptionBn = "পুরনো targetSdk-এ আধুনিক Android নিরাপত্তা সুরক্ষা যেমন explicit exported ফ্ল্যাগ কার্যকর থাকে না।",
                severity = if (appInfo.targetSdkVersion < 28) AuditSeverity.HIGH else AuditSeverity.MEDIUM,
                affectedFile = fileName,
                location = "build.gradle → targetSdk",
                evidence = "targetSdkVersion=${appInfo.targetSdkVersion}",
                impactEn = "Missing cleartext restrictions, intent-filter hardening, and runtime permission protections.",
                impactBn = "ক্লিয়ারটেক্সট ব্লক ও ইনটেন্ট সুরক্ষার ঘাটতি থাকে।",
                confidenceScore = 100,
                confirmed = true,
                falsePositiveNoteEn = "Verified directly from manifest metadata.",
                falsePositiveNoteBn = "ম্যানিফেস্ট থেকে সরাসরি যাচাইকৃত।",
                owaspCategory = "OWASP MASVS-PLATFORM / M8",
                cweId = "CWE-1104",
                remediationEn = "Upgrade targetSdk to a supported modern API level (34+).",
                remediationBn = "targetSdk আধুনিক API লেভেলে (34+) উন্নীত করুন।",
                secureCodeExample = "android { defaultConfig { targetSdk = 35 } }",
            )
        }

        // 5. High-risk permissions audit
        val perms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        val sensitiveMatched = perms.intersect(HIGH_RISK_PERMISSIONS)
        if (sensitiveMatched.isNotEmpty()) {
            findings += AuditFindingDraft(
                ruleId = "APK_DANGEROUS_PERMISSIONS",
                titleEn = "High-Risk Permissions Requested (${sensitiveMatched.size})",
                titleBn = "উচ্চ-ঝুঁকিপূর্ণ পারমিশন চাওয়া হয়েছে (${sensitiveMatched.size}টি)",
                descriptionEn = "The app declares sensitive permissions: ${sensitiveMatched.joinToString { it.substringAfterLast('.') }}.",
                descriptionBn = "অ্যাপটি সংবেদনশীল পারমিশন দাবি করছে: ${sensitiveMatched.joinToString { it.substringAfterLast('.') }}।",
                severity = if (sensitiveMatched.size >= 3) AuditSeverity.HIGH else AuditSeverity.MEDIUM,
                affectedFile = fileName,
                location = "AndroidManifest.xml → <uses-permission>",
                evidence = sensitiveMatched.joinToString(", "),
                impactEn = "Over-privileged apps widen the blast radius if compromised or abused.",
                impactBn = "অপ্রয়োজনীয় পারমিশন ব্যবহারকারীর গোপনীয়তা ও নিরাপত্তায় ঝুঁকি তৈরি করে।",
                confidenceScore = 88,
                confirmed = true,
                falsePositiveNoteEn = "Justify each permission against core app functionality per least-privilege principles.",
                falsePositiveNoteBn = "প্রতিটি পারমিশন অ্যাপের মূল কাজের জন্য সত্যিই দরকার কিনা যাচাই করুন।",
                owaspCategory = "OWASP MASVS-PLATFORM / M6",
                cweId = "CWE-250",
                remediationEn = "Remove unused permissions and prefer zero-permission APIs (Photo Picker, SAF).",
                remediationBn = "অব্যবহৃত পারমিশন বাদ দিন এবং Photo Picker বা SAF ব্যবহার করুন।",
                secureCodeExample = "// Use ActivityResultContracts.PickVisualMedia() instead of READ_MEDIA_IMAGES",
            )
        }

        // 6. Exported components without permission guard
        val unguardedExported = mutableListOf<String>()
        pkgInfo.activities?.filter { it.exported && it.permission.isNullOrBlank() }?.forEach {
            unguardedExported += "Activity: ${it.name.substringAfterLast('.')}"
        }
        pkgInfo.services?.filter { it.exported && it.permission.isNullOrBlank() }?.forEach {
            unguardedExported += "Service: ${it.name.substringAfterLast('.')}"
        }
        pkgInfo.receivers?.filter { it.exported && it.permission.isNullOrBlank() }?.forEach {
            unguardedExported += "Receiver: ${it.name.substringAfterLast('.')}"
        }
        pkgInfo.providers?.filter { it.exported && it.readPermission.isNullOrBlank() && it.writePermission.isNullOrBlank() }?.forEach {
            unguardedExported += "Provider: ${it.name.substringAfterLast('.')}"
        }
        if (unguardedExported.size > 1) {
            findings += AuditFindingDraft(
                ruleId = "APK_EXPORTED_COMPONENTS",
                titleEn = "Unprotected Exported Components (${unguardedExported.size})",
                titleBn = "সুরক্ষাবিহীন এক্সপোর্টেড কম্পোনেন্ট (${unguardedExported.size}টি)",
                descriptionEn = "Exported components without a signature/custom permission can be invoked directly by any other app on the device.",
                descriptionBn = "পারমিশন ছাড়া এক্সপোর্টেড কম্পোনেন্ট ডিভাইসের অন্য যেকোনো অ্যাপ কল করতে পারে।",
                severity = if (unguardedExported.any { it.startsWith("Provider:") || it.startsWith("Service:") }) AuditSeverity.HIGH else AuditSeverity.MEDIUM,
                affectedFile = fileName,
                location = "AndroidManifest.xml",
                evidence = unguardedExported.take(8).joinToString(", "),
                impactEn = "Potential intent spoofing, unauthorized action execution, or data leakage via ContentProvider.",
                impactBn = "অননুমোদিত ইনটেন্ট কল বা ContentProvider থেকে ডেটা ফাঁসের ঝুঁকি।",
                confidenceScore = 82,
                confirmed = false,
                falsePositiveNoteEn = "The main LAUNCHER activity must be exported=true; review all others manually.",
                falsePositiveNoteBn = "মূল LAUNCHER অ্যাক্টিভিটি exported=true হওয়া স্বাভাবিক; বাকিগুলো রিভিউ করুন।",
                owaspCategory = "OWASP MASVS-PLATFORM / M8",
                cweId = "CWE-926",
                remediationEn = "Set android:exported=\"false\" for internal components, or protect them with android:permission.",
                remediationBn = "অভ্যন্তরীণ কম্পোনেন্টে android:exported=\"false\" দিন অথবা পারমিশন দিয়ে সুরক্ষিত করুন।",
                secureCodeExample = "<service android:name=\".InternalSync\" android:exported=\"false\" />",
            )
        }

        // 7. Signing certificate check
        val certs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.signingInfo?.apkContentsSigners?.toList().orEmpty()
        } else {
            pkgInfo.signatures?.toList().orEmpty()
        }
        val subjects = certs.mapNotNull { cert ->
            runCatching {
                val x509 = CertificateFactory.getInstance("X.509")
                    .generateCertificate(cert.toByteArray().inputStream()) as? X509Certificate
                x509?.subjectX500Principal?.name
            }.getOrNull()
        }
        val subjectLabel = subjects.firstOrNull()?.take(120) ?: if (certs.isEmpty()) "None found" else "Certificate present"
        val isDebugSigned = subjects.any { it.contains("Android Debug", ignoreCase = true) }

        if (certs.isEmpty()) {
            findings += AuditFindingDraft(
                ruleId = "APK_UNSIGNED",
                titleEn = "No Readable APK Signature Found",
                titleBn = "পাঠযোগ্য APK সিগনেচার পাওয়া যায়নি",
                descriptionEn = "Could not verify signing certificates on this APK archive.",
                descriptionBn = "এই APK-এর সাইনিং সার্টিফিকেট যাচাই করা যায়নি।",
                severity = AuditSeverity.HIGH,
                affectedFile = fileName,
                location = "META-INF / APK Signing Block",
                evidence = "Signing certificate list empty",
                impactEn = "Unsigned or tampered APKs cannot be trusted or updated safely.",
                impactBn = "আনসাইনড বা পরিবর্তিত APK নিরাপদ নয়।",
                confidenceScore = 85,
                confirmed = true,
                falsePositiveNoteEn = "Rarely occurs on older v2-only archives under legacy API flags.",
                falsePositiveNoteBn = "বিরল ক্ষেত্রে পুরনো API ফ্ল্যাগে এমন হতে পারে।",
                owaspCategory = "OWASP MASVS-RESILIENCE",
                cweId = "CWE-347",
                remediationEn = "Sign release builds with a dedicated upload/release keystore using v2 & v3 schemes.",
                remediationBn = "নিজস্ব রিলিজ কীস্টোর ও v2/v3 স্কিম দিয়ে APK সাইন করুন।",
                secureCodeExample = "// Verify with: apksigner verify --print-certs app-release.apk",
            )
        } else if (isDebugSigned) {
            findings += AuditFindingDraft(
                ruleId = "APK_DEBUG_SIGNED",
                titleEn = "APK Signed With Debug Certificate",
                titleBn = "APK ডিবাগ সার্টিফিকেট দিয়ে সাইন করা",
                descriptionEn = "The signing certificate contains 'CN=Android Debug', meaning anyone can re-sign or spoof updates.",
                descriptionBn = "সার্টিফিকেটে 'CN=Android Debug' আছে, যা প্রোডাকশনের জন্য নিরাপদ নয়।",
                severity = AuditSeverity.HIGH,
                affectedFile = fileName,
                location = "APK Signing Block",
                evidence = subjectLabel,
                impactEn = "Not suitable for production distribution; fails Google Play requirements.",
                impactBn = "প্রোডাকশন বা Play Store-এ প্রকাশের উপযোগী নয়।",
                confidenceScore = 98,
                confirmed = true,
                falsePositiveNoteEn = "Expected for debug/QA APKs only.",
                falsePositiveNoteBn = "শুধুমাত্র ডিবাগ/টেস্ট APK-এর জন্য স্বাভাবিক।",
                owaspCategory = "OWASP MASVS-RESILIENCE",
                cweId = "CWE-295",
                remediationEn = "Generate a private release keystore and store credentials securely in CI secrets.",
                remediationBn = "আলাদা রিলিজ কীস্টোর তৈরি করে নিরাপদ CI সিক্রেটে রাখুন।",
                secureCodeExample = "keytool -genkey -v -keystore release.jks -alias release -keyalg RSA -keysize 2048",
            )
        }

        return SigningInfoSummary(subject = subjectLabel, isDebugSigned = isDebugSigned)
    }

    private fun inspectZipContents(
        apkFile: File,
        displayName: String,
        findings: MutableList<AuditFindingDraft>,
    ): Boolean {
        var hasNetworkSecurityConfig = false
        var scannedBytes = 0L

        runCatching {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements() && scannedBytes < MAX_SCANNED_TEXT_BYTES) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    if (name.contains("network_security_config", ignoreCase = true)) {
                        hasNetworkSecurityConfig = true
                    }
                    val readableText = name.endsWith(".xml") ||
                        name.endsWith(".json") ||
                        name.endsWith(".js") ||
                        name.endsWith(".txt") ||
                        name.endsWith(".properties") ||
                        name.endsWith(".cfg") ||
                        name.endsWith(".env") ||
                        name == "resources.arsc"

                    if (!readableText || entry.isDirectory || entry.size > MAX_SINGLE_ENTRY_BYTES) continue
                    val text = runCatching {
                        zip.getInputStream(entry).bufferedReader(Charsets.UTF_8).use { reader ->
                            val raw = reader.readText()
                            scannedBytes += raw.length
                            raw
                        }
                    }.getOrNull() ?: continue

                    scanTextForSecretsAndUrls(text, name, findings)
                }
            }
        }

        if (!hasNetworkSecurityConfig) {
            findings += AuditFindingDraft(
                ruleId = "APK_NO_NETWORK_SEC_CONFIG",
                titleEn = "No Custom Network Security Config Detected",
                titleBn = "কাস্টম Network Security Config পাওয়া যায়নি",
                descriptionEn = "Consider adding res/xml/network_security_config.xml to explicitly block cleartext HTTP traffic and pin TLS trust anchors where appropriate.",
                descriptionBn = "ক্লিয়ারটেক্সট HTTP বন্ধ রাখতে ও TLS ট্রাস্ট নিয়ন্ত্রণ করতে network_security_config.xml যোগ করুন।",
                severity = AuditSeverity.LOW,
                affectedFile = displayName,
                location = "res/xml/network_security_config.xml",
                evidence = "No matching entry inside APK archive",
                impactEn = "Relies solely on OS defaults across older Android versions.",
                impactBn = "পুরনো Android ভার্সনে শুধু ডিফল্ট সেটিংসের ওপর নির্ভর করে।",
                confidenceScore = 70,
                confirmed = false,
                falsePositiveNoteEn = "Android 9+ blocks cleartext by default; config file may be renamed by obfuscators.",
                falsePositiveNoteBn = "Android 9+ ডিফল্টভাবে HTTP ব্লক করে; ওবফাস্কেশনে নাম বদলাতে পারে।",
                owaspCategory = "OWASP MASVS-NETWORK / M5",
                cweId = "CWE-319",
                remediationEn = "Add network_security_config.xml with cleartextTrafficPermitted=\"false\".",
                remediationBn = "cleartextTrafficPermitted=\"false\" সহ network_security_config.xml যোগ করুন।",
                secureCodeExample = "<network-security-config><base-config cleartextTrafficPermitted=\"false\" /></network-security-config>",
            )
        }
        return hasNetworkSecurityConfig
    }

    private fun manifestFlags(includeSigning: Boolean): Int {
        val base = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS
        if (!includeSigning) return base
        return base or if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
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
        const val ENGINE_VERSION = "apk-static-1.1"
        private const val MAX_APK_BYTES = 120L * 1024L * 1024L
        private const val MAX_SINGLE_ENTRY_BYTES = 1L * 1024L * 1024L
        private const val MAX_SCANNED_TEXT_BYTES = 4L * 1024L * 1024L

        private val TRUSTED_STORES = setOf(
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "com.amazon.venezia",
            "com.huawei.appmarket",
        )

        val HIGH_RISK_PERMISSIONS = setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.QUERY_ALL_PACKAGES",
        )

        private val SECRET_REGEXES = listOf(
            "AWS_KEY" to Regex("""AKIA[0-9A-Z]{16}"""),
            "GOOGLE_API_KEY" to Regex("""AIza[0-9A-Za-z\-_]{35}"""),
            "PRIVATE_KEY" to Regex("""-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"""),
            "OPENAI_TOKEN" to Regex("""sk-[A-Za-z0-9]{20,}"""),
        )

        private val CLEARTEXT_HTTP_REGEX = Regex("""http://(?!(localhost|127\.0\.0\.1|schemas\.android\.com|www\.w3\.org|ns\.adobe\.com))[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}""")

        fun classifyPermission(
            name: String,
            protectionLevel: Int,
            isGranted: Boolean? = null,
        ): PermissionDetail {
            val short = name.substringAfterLast('.')
            val highRisk = name in HIGH_RISK_PERMISSIONS
            val dangerous = highRisk || protectionLevel == PermissionInfo.PROTECTION_DANGEROUS
            val levelLabel = when {
                protectionLevel == PermissionInfo.PROTECTION_DANGEROUS -> "Dangerous"
                protectionLevel == PermissionInfo.PROTECTION_SIGNATURE -> "Signature"
                protectionLevel == PermissionInfo.PROTECTION_SIGNATURE_OR_SYSTEM -> "Privileged"
                highRisk -> "High Risk"
                else -> "Normal"
            }
            val category = when {
                short.contains("SMS") || short.contains("MMS") -> "SMS & Messaging"
                short.contains("CALL") || short.contains("PHONE") -> "Phone & Calls"
                short.contains("LOCATION") -> "Location"
                short.contains("CAMERA") || short.contains("AUDIO") || short.contains("RECORD") -> "Camera & Mic"
                short.contains("OVERLAY") || short.contains("ALERT_WINDOW") || short.contains("ACCESSIBILITY") -> "Overlay / Control"
                short.contains("INSTALL") || short.contains("PACKAGES") -> "App Management"
                short.contains("CONTACT") -> "Contacts"
                short.contains("STORAGE") || short.contains("MEDIA") -> "Storage & Media"
                short.contains("INTERNET") || short.contains("NETWORK") || short.contains("WIFI") -> "Network"
                else -> "General"
            }
            return PermissionDetail(
                name = name,
                shortName = short,
                protectionLevel = levelLabel,
                category = category,
                isDangerous = dangerous,
                isHighRisk = highRisk,
                isGranted = isGranted,
            )
        }

        fun buildReconstructedManifestXml(inspection: ApkManifestInspection): String {
            return buildString {
                appendLine("""<?xml version="1.0" encoding="utf-8"?>""")
                appendLine("""<manifest xmlns:android="http://schemas.android.com/apk/res/android"""")
                appendLine("""    package="${inspection.packageName}"""")
                appendLine("""    android:versionCode="${inspection.versionCode}"""")
                appendLine("""    android:versionName="${inspection.versionName}">""")
                appendLine()
                appendLine("""    <uses-sdk android:minSdkVersion="${inspection.minSdk}" android:targetSdkVersion="${inspection.targetSdk}" />""")
                if (inspection.permissions.isNotEmpty()) {
                    appendLine()
                    inspection.permissions.take(40).forEach { perm ->
                        appendLine("""    <uses-permission android:name="${perm.name}" />""")
                    }
                    if (inspection.permissions.size > 40) {
                        appendLine("""    <!-- +${inspection.permissions.size - 40} more permissions -->""")
                    }
                }
                appendLine()
                appendLine("""    <application""")
                appendLine("""        android:label="${inspection.appLabel.replace("\"", "&quot;")}"""")
                appendLine("""        android:debuggable="${inspection.isDebuggable}"""")
                appendLine("""        android:allowBackup="${inspection.allowsBackup}"""")
                appendLine("""        android:usesCleartextTraffic="${inspection.usesCleartextTraffic}"""")
                appendLine("""        android:testOnly="${inspection.isTestOnly}" >""")
                if (inspection.exportedComponents.isNotEmpty()) {
                    appendLine()
                    appendLine("""        <!-- Exported Components (${inspection.exportedComponents.size}) -->""")
                    inspection.exportedComponents.take(35).forEach { comp ->
                        val permAttr = if (comp.permission != null) """ android:permission="${comp.permission}"""" else ""
                        val launcherComment = if (comp.isLauncher) " <!-- LAUNCHER -->" else ""
                        appendLine("""        <${comp.type.xmlTag} android:name="${comp.name}" android:exported="true"$permAttr />$launcherComment""")
                    }
                    if (inspection.exportedComponents.size > 35) {
                        appendLine("""        <!-- +${inspection.exportedComponents.size - 35} more exported components -->""")
                    }
                }
                appendLine("""    </application>""")
                appendLine("""</manifest>""")
            }.trimEnd()
        }

        /**
         * Pure helper exposed for JVM unit testing.
         */
        fun scanTextForSecretsAndUrls(
            text: String,
            entryName: String,
            out: MutableList<AuditFindingDraft>,
        ) {
            for ((label, regex) in SECRET_REGEXES) {
                val match = regex.find(text)
                if (match != null) {
                    val masked = match.value.take(6) + "••••" + match.value.takeLast(3)
                    out += AuditFindingDraft(
                        ruleId = "APK_SECRET_$label",
                        titleEn = "Potential Hardcoded Secret ($label)",
                        titleBn = "হার্ডকোডেড সিক্রেট/কী-এর ঝুঁকি ($label)",
                        descriptionEn = "A pattern matching $label was found inside $entryName.",
                        descriptionBn = "$entryName ফাইলের ভেতরে $label-এর মতো একটি গোপন কী পাওয়া গেছে।",
                        severity = AuditSeverity.CRITICAL,
                        affectedFile = entryName,
                        location = "APK Entry",
                        evidence = masked,
                        impactEn = "Exposed keys can be abused for unauthorized billing, API access, or account takeover.",
                        impactBn = "ফাঁস হওয়া কী ব্যবহার করে অননুমোদিত API অ্যাক্সেস বা আর্থিক ক্ষতি হতে পারে।",
                        confidenceScore = 90,
                        confirmed = false,
                        falsePositiveNoteEn = "Verify whether the key is strictly public/restricted by package+SHA1.",
                        falsePositiveNoteBn = "কী-টি প্যাকেজ নাম ও SHA-1 দিয়ে রেস্ট্রিক্টেড কিনা যাচাই করুন।",
                        owaspCategory = "OWASP MASVS-STORAGE / M1",
                        cweId = "CWE-798",
                        remediationEn = "Rotate the exposed credential and proxy sensitive calls via a backend server.",
                        remediationBn = "কী-টি রোটেশন/রিভোক করুন এবং ব্যাকএন্ড সার্ভারের মাধ্যমে কল করুন।",
                        secureCodeExample = "// Store secrets only in server environment variables, never in APK assets.",
                    )
                }
            }
            val httpMatch = CLEARTEXT_HTTP_REGEX.find(text)
            if (httpMatch != null) {
                val url = httpMatch.value.lowercase(Locale.ROOT).take(80)
                out += AuditFindingDraft(
                    ruleId = "APK_CLEARTEXT_URL",
                    titleEn = "Cleartext HTTP Endpoint Found",
                    titleBn = "আনএনক্রিপ্টেড HTTP URL পাওয়া গেছে",
                    descriptionEn = "Non-TLS HTTP URL detected inside $entryName.",
                    descriptionBn = "$entryName ফাইলে এনক্রিপশনবিহীন HTTP URL পাওয়া গেছে।",
                    severity = AuditSeverity.MEDIUM,
                    affectedFile = entryName,
                    location = "APK Entry",
                    evidence = url,
                    impactEn = "Traffic over HTTP is vulnerable to interception or tampering (MITM).",
                    impactBn = "HTTP ট্রাফিক মাঝপথে পড়া বা পরিবর্তন করা সম্ভব (MITM)।",
                    confidenceScore = 72,
                    confirmed = false,
                    falsePositiveNoteEn = "Ignore XML namespaces or non-runtime documentation strings.",
                    falsePositiveNoteBn = "XML নেমস্পেস বা ডকুমেন্টেশন স্ট্রিং হলে এটি ক্ষতিকর নয়।",
                    owaspCategory = "OWASP MASVS-NETWORK / M5",
                    cweId = "CWE-319",
                    remediationEn = "Migrate all production API endpoints to HTTPS with valid TLS certificates.",
                    remediationBn = "সব API এন্ডপয়েন্টে HTTPS ব্যবহার করুন।",
                    secureCodeExample = "const val API_BASE = \"https://api.example.com/v1/\"",
                )
            }
        }
    }
}
