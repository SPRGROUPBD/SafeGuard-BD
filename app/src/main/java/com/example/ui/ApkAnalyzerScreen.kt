package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.audit.ApkSecurityAnalyzer
import com.example.audit.AuditFindingDraft
import com.example.audit.AuditSeverity
import com.example.data.local.ScanSessionEntity
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme
import java.util.Locale

private enum class PermissionFilter(val labelEn: String, val labelBn: String) {
    ALL("All", "সব"),
    HIGH_RISK("High Risk", "উচ্চ ঝুঁকি"),
    DANGEROUS("Dangerous", "সংবেদনশীল"),
    NORMAL("Normal", "সাধারণ"),
}

private enum class ExportedFilter(val labelEn: String, val labelBn: String) {
    ALL("All", "সব"),
    ACTIVITIES("Activities", "অ্যাক্টিভিটি"),
    EXPOSED("Exposed", "উন্মুক্ত"),
    SERVICES("Services", "সার্ভিস"),
    RECEIVERS("Receivers", "রিসিভার"),
    PROVIDERS("Providers", "প্রোভাইডার"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ApkAnalyzerScreen(
    analysis: ApkSecurityAnalyzer.ApkDetailedAnalysis,
    savedSession: ScanSessionEntity?,
    isBn: Boolean,
    onBack: () -> Unit,
    onOpenFullReport: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onUninstallPackage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onBack)
    val context = LocalContext.current
    val sec = SafeGuardTheme.securityColors
    val inspection = analysis.inspection
    val findings = analysis.output.findings
    val score = savedSession?.securityScore ?: 100
    val scoreColor = when {
        score >= 80 -> sec.safe
        score >= 55 -> sec.suspicious
        else -> sec.malicious
    }

    var selectedTabIndex by remember { mutableIntStateOf(0) }
    var permissionFilter by remember { mutableStateOf(PermissionFilter.ALL) }
    var exportedFilter by remember { mutableStateOf(ExportedFilter.ALL) }

    val tabTitles = remember(isBn, inspection, findings) {
        if (isBn) {
            listOf(
                "ম্যানিফেস্ট",
                "পারমিশন (${inspection.permissions.size})",
                "এক্সপোর্টেড (${inspection.exportedComponents.size})",
                "ঝুঁকি (${findings.size})",
            )
        } else {
            listOf(
                "Manifest",
                "Perms (${inspection.permissions.size})",
                "Exported (${inspection.exportedComponents.size})",
                "Findings (${findings.size})",
            )
        }
    }

    val filteredPermissions = remember(inspection.permissions, permissionFilter) {
        when (permissionFilter) {
            PermissionFilter.ALL -> inspection.permissions
            PermissionFilter.HIGH_RISK -> inspection.permissions.filter { it.isHighRisk }
            PermissionFilter.DANGEROUS -> inspection.permissions.filter { it.isDangerous }
            PermissionFilter.NORMAL -> inspection.permissions.filter { !it.isDangerous }
        }
    }

    val filteredExported = remember(inspection.exportedComponents, exportedFilter) {
        when (exportedFilter) {
            ExportedFilter.ALL -> inspection.exportedComponents
            ExportedFilter.ACTIVITIES -> inspection.exportedComponents.filter {
                it.type == ApkSecurityAnalyzer.ComponentType.ACTIVITY
            }
            ExportedFilter.EXPOSED -> inspection.exportedComponents.filter {
                !it.isGuarded && !it.isLauncher
            }
            ExportedFilter.SERVICES -> inspection.exportedComponents.filter {
                it.type == ApkSecurityAnalyzer.ComponentType.SERVICE
            }
            ExportedFilter.RECEIVERS -> inspection.exportedComponents.filter {
                it.type == ApkSecurityAnalyzer.ComponentType.RECEIVER
            }
            ExportedFilter.PROVIDERS -> inspection.exportedComponents.filter {
                it.type == ApkSecurityAnalyzer.ComponentType.PROVIDER
            }
        }
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("apk_analyzer_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("apk_analyzer_back_button"),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = if (isBn) "পিছনে যান" else "Back",
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = inspection.appLabel,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = inspection.packageName,
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                actions = {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = scoreColor.copy(alpha = 0.16f),
                        border = BorderStroke(1.dp, scoreColor.copy(alpha = 0.45f)),
                        modifier = Modifier.padding(end = 12.dp),
                    ) {
                        Text(
                            text = "$score/100",
                            style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                            fontWeight = FontWeight.Bold,
                            color = scoreColor,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            PrimaryTabRow(selectedTabIndex = selectedTabIndex) {
                tabTitles.forEachIndexed { index, title ->
                    Tab(
                        selected = selectedTabIndex == index,
                        onClick = { selectedTabIndex = index },
                        text = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.testTag("apk_tab_$index"),
                    )
                }
            }

            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                // Header summary strip
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        border = BorderStroke(1.dp, scoreColor.copy(alpha = 0.35f)),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                SummaryStatBox(
                                    label = if (isBn) "পারমিশন" else "High-Risk",
                                    value = "${inspection.highRiskPermissionCount}",
                                    accent = if (inspection.highRiskPermissionCount > 0) sec.suspicious else sec.safe,
                                    modifier = Modifier.weight(1f),
                                )
                                SummaryStatBox(
                                    label = if (isBn) "অ্যাক্টিভিটি" else "Exp. Acts",
                                    value = "${inspection.exportedActivities.size}",
                                    accent = if (inspection.exportedActivities.any { !it.isGuarded && !it.isLauncher }) {
                                        sec.malicious
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    },
                                    modifier = Modifier.weight(1f),
                                )
                                SummaryStatBox(
                                    label = if (isBn) "উন্মুক্ত" else "Exposed",
                                    value = "${inspection.exposedExportedCount}",
                                    accent = if (inspection.exposedExportedCount > 0) sec.malicious else sec.safe,
                                    modifier = Modifier.weight(1f),
                                )
                                SummaryStatBox(
                                    label = if (isBn) "ঝুঁকি" else "Findings",
                                    value = "${findings.size}",
                                    accent = if (findings.any { it.severity == AuditSeverity.CRITICAL || it.severity == AuditSeverity.HIGH }) {
                                        sec.malicious
                                    } else {
                                        sec.safe
                                    },
                                    modifier = Modifier.weight(1f),
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    onClick = onOpenFullReport,
                                    enabled = savedSession != null,
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("apk_open_report_button"),
                                ) {
                                    Icon(Icons.Rounded.Description, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isBn) "রিপোর্ট / PDF" else "Report / Export", maxLines = 1)
                                }
                                if (inspection.isInstalledApp) {
                                    OutlinedButton(
                                        onClick = { onOpenAppInfo(inspection.packageName) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    ) {
                                        Icon(Icons.Rounded.Info, null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text(if (isBn) "ইনফো" else "Info", maxLines = 1)
                                    }
                                    if (inspection.packageName != context.packageName) {
                                        IconButton(
                                            onClick = { onUninstallPackage(inspection.packageName) },
                                            modifier = Modifier.testTag("apk_uninstall_button"),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.DeleteForever,
                                                contentDescription = if (isBn) "অ্যাপ আনইনস্টল" else "Uninstall app",
                                                tint = sec.malicious,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                when (selectedTabIndex) {
                    // Tab 0: Manifest & Metadata
                    0 -> {
                        item {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(18.dp),
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(Icons.Rounded.Android, null, tint = MaterialTheme.colorScheme.primary)
                                        Text(
                                            text = if (isBn) "প্যাকেজ ও সাইনিং তথ্য" else "Package & Signing Metadata",
                                            style = MaterialTheme.typography.titleSmall,
                                        )
                                    }
                                    ManifestMetaRow(if (isBn) "উৎস" else "Source", inspection.installerName)
                                    ManifestMetaRow(
                                        if (isBn) "ভার্সন" else "Version",
                                        "${inspection.versionName} (code ${inspection.versionCode})",
                                    )
                                    ManifestMetaRow(
                                        "SDK Levels",
                                        "minSdk ${inspection.minSdk} · targetSdk ${inspection.targetSdk}",
                                    )
                                    ManifestMetaRow(
                                        if (isBn) "সাইজ" else "APK Size",
                                        formatApkSize(inspection.apkSizeBytes),
                                    )
                                    ManifestMetaRow(
                                        if (isBn) "কম্পোনেন্ট" else "Components",
                                        "A:${inspection.totalActivities} · S:${inspection.totalServices} · R:${inspection.totalReceivers} · P:${inspection.totalProviders}",
                                    )
                                    ManifestMetaRow(
                                        if (isBn) "সাইনিং" else "Signer",
                                        inspection.signingSubject,
                                    )
                                }
                            }
                        }

                        item {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(18.dp),
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = if (isBn) "AndroidManifest নিরাপত্তা ফ্ল্যাগ" else "AndroidManifest Security Flags",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    ManifestFlagRow("android:debuggable", inspection.isDebuggable, badWhenTrue = true)
                                    ManifestFlagRow("android:usesCleartextTraffic", inspection.usesCleartextTraffic, badWhenTrue = true)
                                    ManifestFlagRow("android:allowBackup", inspection.allowsBackup, badWhenTrue = true)
                                    ManifestFlagRow("android:testOnly", inspection.isTestOnly, badWhenTrue = true)
                                    ManifestFlagRow("network_security_config.xml", inspection.hasNetworkSecurityConfig, badWhenTrue = false)
                                    ManifestFlagRow("Debug Certificate", inspection.isDebugSigned, badWhenTrue = true)
                                }
                            }
                        }

                        item {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(18.dp),
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = "AndroidManifest.xml",
                                            style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        )
                                        IconButton(
                                            onClick = {
                                                val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cb.setPrimaryClip(
                                                    ClipData.newPlainText(
                                                        "AndroidManifest.xml",
                                                        inspection.rawManifestXmlPreview,
                                                    ),
                                                )
                                                Toast.makeText(
                                                    context,
                                                    if (isBn) "Manifest XML কপি হয়েছে" else "Manifest XML copied",
                                                    Toast.LENGTH_SHORT,
                                                ).show()
                                            },
                                            modifier = Modifier.testTag("copy_manifest_xml_button"),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.ContentCopy,
                                                contentDescription = if (isBn) "XML কপি করুন" else "Copy Manifest XML",
                                            )
                                        }
                                    }
                                    Text(
                                        text = if (isBn) {
                                            "PackageManager ও APK আর্কাইভ থেকে পুনর্গঠিত পাঠযোগ্য ম্যানিফেস্ট:"
                                        } else {
                                            "Readable manifest reconstructed from PackageManager & APK metadata:"
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    ) {
                                        Text(
                                            text = inspection.rawManifestXmlPreview,
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                            color = MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .horizontalScroll(rememberScrollState())
                                                .padding(12.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Tab 1: Permissions
                    1 -> {
                        item {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                PermissionFilter.entries.forEach { filter ->
                                    FilterChip(
                                        selected = permissionFilter == filter,
                                        onClick = { permissionFilter = filter },
                                        label = { Text(if (isBn) filter.labelBn else filter.labelEn, maxLines = 1) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    )
                                }
                            }
                        }
                        if (filteredPermissions.isEmpty()) {
                            item {
                                EmptySectionCard(
                                    if (isBn) "এই ফিল্টারে কোনো পারমিশন নেই।" else "No permissions match this filter.",
                                )
                            }
                        } else {
                            items(filteredPermissions, key = { it.name }) { perm ->
                                PermissionRowCard(perm = perm, isBn = isBn)
                            }
                        }
                    }

                    // Tab 2: Exported Components & Activities
                    2 -> {
                        item {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                ExportedFilter.entries.forEach { filter ->
                                    FilterChip(
                                        selected = exportedFilter == filter,
                                        onClick = { exportedFilter = filter },
                                        label = { Text(if (isBn) filter.labelBn else filter.labelEn, maxLines = 1) },
                                        modifier = Modifier
                                            .heightIn(min = 48.dp)
                                            .testTag("exported_filter_${filter.name.lowercase()}"),
                                    )
                                }
                            }
                        }
                        if (filteredExported.isEmpty()) {
                            item {
                                EmptySectionCard(
                                    if (isBn) "এই ফিল্টারে কোনো এক্সপোর্টেড কম্পোনেন্ট নেই।" else "No exported components match this filter.",
                                )
                            }
                        } else {
                            items(
                                filteredExported,
                                key = { "${it.type.name}_${it.name}" },
                            ) { comp ->
                                ExportedComponentCard(component = comp, isBn = isBn)
                            }
                        }
                    }

                    // Tab 3: Vulnerability Findings
                    3 -> {
                        if (findings.isEmpty()) {
                            item {
                                InfoNoticeBanner(
                                    message = if (isBn) {
                                        "কোনো স্ট্যাটিক APK ঝুঁকি মেলেনি। ম্যানুয়াল রিভিউ করে নিন।"
                                    } else {
                                        "No static APK vulnerability patterns matched. Always pair with manual review."
                                    },
                                    isWarning = false,
                                )
                            }
                        } else {
                            items(
                                findings,
                                key = { "${it.ruleId}_${it.affectedFile}_${it.location}" },
                            ) { finding ->
                                CompactFindingCard(finding = finding, isBn = isBn)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryStatBox(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = accent.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.3f)),
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                fontWeight = FontWeight.Bold,
                color = accent,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun ManifestMetaRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ManifestFlagRow(
    name: String,
    enabled: Boolean,
    badWhenTrue: Boolean,
) {
    val sec = SafeGuardTheme.securityColors
    val isRisky = if (badWhenTrue) enabled else !enabled
    val badgeColor = if (isRisky) sec.suspicious else sec.safe
    val badgeIcon = if (isRisky) Icons.Rounded.WarningAmber else Icons.Rounded.CheckCircle

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = name,
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = badgeColor.copy(alpha = 0.16f),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Icon(badgeIcon, null, tint = badgeColor, modifier = Modifier.size(14.dp))
                Text(
                    text = if (enabled) "TRUE" else "FALSE",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    fontWeight = FontWeight.Bold,
                    color = badgeColor,
                )
            }
        }
    }
}

@Composable
private fun PermissionRowCard(
    perm: ApkSecurityAnalyzer.PermissionDetail,
    isBn: Boolean,
) {
    val sec = SafeGuardTheme.securityColors
    val accent = when {
        perm.isHighRisk -> sec.malicious
        perm.isDangerous -> sec.suspicious
        else -> MaterialTheme.colorScheme.outlineVariant
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, accent.copy(alpha = if (perm.isDangerous) 0.55f else 0.7f)),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = perm.shortName,
                    style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = (if (perm.isDangerous) accent else sec.safe).copy(alpha = 0.16f),
                ) {
                    Text(
                        text = perm.protectionLevel.uppercase(Locale.ROOT),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = if (perm.isDangerous) accent else sec.safe,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            Text(
                text = perm.name,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            val grantedText = when (perm.isGranted) {
                true -> if (isBn) " · অনুমোদিত" else " · Granted"
                false -> if (isBn) " · বন্ধ" else " · Denied"
                null -> ""
            }
            Text(
                text = "${perm.category}$grantedText",
                style = MaterialTheme.typography.bodySmall,
                color = if (perm.isGranted == true && perm.isHighRisk) sec.malicious else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ExportedComponentCard(
    component: ApkSecurityAnalyzer.ExportedComponentDetail,
    isBn: Boolean,
) {
    val sec = SafeGuardTheme.securityColors
    val isExposed = !component.isGuarded && !component.isLauncher
    val badgeColor = when {
        component.isLauncher -> MaterialTheme.colorScheme.primary
        component.isGuarded -> sec.safe
        else -> sec.malicious
    }
    val badgeLabel = when {
        component.isLauncher -> "LAUNCHER"
        component.isGuarded -> if (isBn) "সুরক্ষিত" else "GUARDED"
        else -> if (isBn) "উন্মুক্ত" else "EXPOSED"
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, if (isExposed) sec.malicious.copy(alpha = 0.5f) else MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = if (component.isGuarded) Icons.Rounded.Lock else Icons.Rounded.OpenInNew,
                        contentDescription = null,
                        tint = badgeColor,
                        modifier = Modifier.size(16.dp),
                    )
                    Text(
                        text = component.shortName,
                        style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = badgeColor.copy(alpha = 0.16f),
                ) {
                    Text(
                        text = "${component.type.label.uppercase(Locale.ROOT)} · $badgeLabel",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = badgeColor,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            Text(
                text = component.name,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = if (component.permission != null) {
                    "android:permission=\"${component.permission}\""
                } else if (component.isLauncher) {
                    if (isBn) "অ্যাপের মূল লঞ্চার অ্যাক্টিভিটি (exported=true স্বাভাবিক)" else "Main entry launcher activity (exported=true expected)"
                } else {
                    if (isBn) "কোনো পারমিশন গার্ড নেই — অন্য অ্যাপ কল করতে পারে" else "No permission guard — invokable by other installed apps"
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (isExposed) sec.malicious else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun CompactFindingCard(
    finding: AuditFindingDraft,
    isBn: Boolean,
) {
    val sec = SafeGuardTheme.securityColors
    val accent = when (finding.severity) {
        AuditSeverity.CRITICAL -> sec.malicious
        AuditSeverity.HIGH -> Color(0xFFF97316)
        AuditSeverity.MEDIUM -> sec.suspicious
        AuditSeverity.LOW -> sec.unknown
        AuditSeverity.INFORMATIONAL -> MaterialTheme.colorScheme.outline
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(shape = RoundedCornerShape(6.dp), color = accent.copy(alpha = 0.16f)) {
                    Text(
                        text = if (isBn) finding.severity.labelBn else finding.severity.labelEn,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                    )
                }
                Text(
                    text = "${finding.cweId} · ${finding.owaspCategory}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = if (isBn) finding.titleBn else finding.titleEn,
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = if (isBn) finding.descriptionBn else finding.descriptionEn,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = (if (isBn) "সমাধান: " else "Fix: ") + if (isBn) finding.remediationBn else finding.remediationEn,
                style = MaterialTheme.typography.bodySmall,
                color = sec.safe,
            )
        }
    }
}

@Composable
private fun EmptySectionCard(message: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(Icons.Rounded.Shield, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun formatApkSize(bytes: Long): String {
    if (bytes <= 0L) return "Unknown"
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) String.format(Locale.US, "%.1f MB", mb)
    else String.format(Locale.US, "%.0f KB", bytes / 1024.0)
}
