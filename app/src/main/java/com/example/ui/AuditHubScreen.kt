package com.example.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LocalFireDepartment
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.audit.ApkSecurityAnalyzer
import com.example.audit.AuditScanType
import com.example.audit.SourceCodeAnalyzer
import com.example.audit.SourceLanguage
import com.example.data.local.ScanSessionEntity
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

@Composable
fun AuditHubScreen(
    auditViewModel: AuditViewModel,
    isBn: Boolean,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val sec = SafeGuardTheme.securityColors

    val recentScans by auditViewModel.recentScans.collectAsStateWithLifecycle()
    val isScanning by auditViewModel.isScanning.collectAsStateWithLifecycle()
    val scanProgress by auditViewModel.scanProgress.collectAsStateWithLifecycle()
    val sourceFileName by auditViewModel.sourceFileName.collectAsStateWithLifecycle()
    val sourceCode by auditViewModel.sourceCodeInput.collectAsStateWithLifecycle()
    val sourceLang by auditViewModel.sourceLanguage.collectAsStateWithLifecycle()
    val websiteUrl by auditViewModel.websiteUrlInput.collectAsStateWithLifecycle()
    val websiteAuth by auditViewModel.websiteAuthorized.collectAsStateWithLifecycle()
    val firebaseFile by auditViewModel.firebaseFileName.collectAsStateWithLifecycle()
    val firebaseText by auditViewModel.firebaseRulesInput.collectAsStateWithLifecycle()
    val installedApps by auditViewModel.installedApps.collectAsStateWithLifecycle()
    val isLoadingInstalledApps by auditViewModel.isLoadingInstalledApps.collectAsStateWithLifecycle()
    val installedAppSearch by auditViewModel.installedAppSearch.collectAsStateWithLifecycle()
    val includeSystemApps by auditViewModel.includeSystemApps.collectAsStateWithLifecycle()

    var activeTool by remember { mutableStateOf(AuditScanType.APK_FILE) }

    LaunchedEffect(activeTool) {
        if (activeTool == AuditScanType.APK_FILE && installedApps.isEmpty() && !isLoadingInstalledApps) {
            auditViewModel.loadInstalledApps()
        }
    }

    val filteredInstalledApps = remember(installedApps, installedAppSearch) {
        val query = installedAppSearch.trim()
        if (query.isEmpty()) installedApps
        else installedApps.filter {
            it.appLabel.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) auditViewModel.scanApkUri(context, uri)
    }

    val codePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) auditViewModel.loadTextFromUri(context, uri, forFirebase = false)
    }

    val firebasePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) auditViewModel.loadTextFromUri(context, uri, forFirebase = true)
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("audit_hub_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Header card
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = if (isBn) "ইউনিভার্সাল সিকিউরিটি স্ক্যানার" else "Universal Security Scanner",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (isBn) {
                            "SPR IT ZONE · আসল স্ট্যাটিক ও অনুমোদিত প্যাসিভ অ্যানালাইসিস ইঞ্জিন (কোনো ভুয়া স্ক্যান রেজাল্ট নেই)।"
                        } else {
                            "SPR IT ZONE · Real static & authorized passive analysis engines. Zero fabricated findings."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (isScanning) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        scanProgress?.let {
                            Text(
                                text = it,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }

        // Engine selector chips
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                AuditScanType.entries.forEach { type ->
                    val icon = when (type) {
                        AuditScanType.APK_FILE -> Icons.Rounded.Android
                        AuditScanType.SOURCE_CODE -> Icons.Rounded.Code
                        AuditScanType.WEBSITE_API -> Icons.Rounded.Language
                        AuditScanType.FIREBASE_RULES -> Icons.Rounded.LocalFireDepartment
                    }
                    FilterChip(
                        selected = activeTool == type,
                        onClick = { activeTool = type },
                        leadingIcon = { Icon(icon, null, modifier = Modifier.size(18.dp)) },
                        label = { Text(if (isBn) type.labelBn else type.labelEn, maxLines = 1) },
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("audit_tool_${type.name.lowercase()}"),
                    )
                }
            }
        }

        // Active Analyzer Panel
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    when (activeTool) {
                        AuditScanType.APK_FILE -> {
                            Text(
                                text = if (isBn) "অ্যান্ড্রয়েড APK ও ইনস্টলড অ্যাপ অ্যানালাইজার" else "Android APK & Installed App Analyzer",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                text = if (isBn) {
                                    "AndroidManifest.xml, পারমিশন, এক্সপোর্টেড অ্যাক্টিভিটি, সাইনিং সার্টিফিকেট, debuggable/backup ফ্ল্যাগ ও সিক্রেট কী পরীক্ষা করে। .apk ফাইল অথবা নিচের আগে ইনস্টল করা অ্যাপ বেছে নিন।"
                                } else {
                                    "Inspects AndroidManifest.xml, permissions, exported activities, signing certs, debuggable/backup flags, and hardcoded secrets. Pick an .apk file or audit any already-installed app below."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Button(
                                onClick = {
                                    apkPicker.launch(
                                        arrayOf(
                                            "application/vnd.android.package-archive",
                                            "application/octet-stream",
                                            "application/zip",
                                        ),
                                    )
                                },
                                enabled = !isScanning,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("pick_apk_file_button"),
                            ) {
                                Icon(Icons.Rounded.FileOpen, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(if (isBn) ".APK ফাইল নির্বাচন ও স্ক্যান করুন" else "Select & Audit .APK File")
                            }
                        }

                        AuditScanType.SOURCE_CODE -> {
                            Text(
                                text = if (isBn) "সোর্স কোড অ্যানালাইজার (৯টি ভাষা)" else "Source Code Analyzer (9 Languages)",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                SourceLanguage.entries.forEach { lang ->
                                    FilterChip(
                                        selected = sourceLang == lang,
                                        onClick = { auditViewModel.sourceLanguage.value = lang },
                                        label = { Text(lang.displayName, maxLines = 1) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    )
                                }
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = if (isBn) "নমুনা:" else "Samples:",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                SourceCodeAnalyzer.QUICK_SAMPLES.forEach { sample ->
                                    AssistChip(
                                        onClick = {
                                            auditViewModel.sourceLanguage.value = sample.language
                                            auditViewModel.sourceFileName.value = sample.fileName
                                            auditViewModel.sourceCodeInput.value = sample.code
                                        },
                                        label = {
                                            Text(
                                                text = if (isBn) sample.labelBn else sample.labelEn,
                                                maxLines = 1,
                                            )
                                        },
                                        modifier = Modifier
                                            .heightIn(min = 48.dp)
                                            .testTag("source_sample_${sample.id}"),
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = sourceFileName,
                                onValueChange = { auditViewModel.sourceFileName.value = it },
                                label = { Text(if (isBn) "ফাইলের নাম" else "File Name") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = sourceCode,
                                onValueChange = { auditViewModel.sourceCodeInput.value = it },
                                label = { Text(if (isBn) "সোর্স কোড পেস্ট করুন" else "Paste source code") },
                                minLines = 5,
                                maxLines = 10,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("source_code_input"),
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { codePicker.launch(arrayOf("text/*", "application/octet-stream")) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp),
                                ) {
                                    Icon(Icons.Rounded.FileOpen, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isBn) "ফাইল খুলুন" else "Pick File", maxLines = 1)
                                }
                                Button(
                                    onClick = auditViewModel::scanSourceCode,
                                    enabled = !isScanning,
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("run_source_scan_button"),
                                ) {
                                    Icon(Icons.Rounded.Security, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isBn) "স্ক্যান করুন" else "Scan Code", maxLines = 1)
                                }
                            }
                        }

                        AuditScanType.WEBSITE_API -> {
                            Text(
                                text = if (isBn) "ওয়েবসাইট ও API প্যাসিভ অ্যানালাইজার" else "Website & API Passive Analyzer",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            InfoNoticeBanner(
                                message = if (isBn) {
                                    "শুধুমাত্র আপনার মালিকানাধীন বা লিখিত অনুমোদিত সাইটে প্যাসিভ TLS ও সিকিউরিটি হেডার চেক করুন।"
                                } else {
                                    "Authorized targets only. Performs strictly passive TLS, header, CORS, cookie, and disclosure checks (zero exploits or fuzzing)."
                                },
                                isWarning = true,
                            )
                            OutlinedTextField(
                                value = websiteUrl,
                                onValueChange = { auditViewModel.websiteUrlInput.value = it },
                                label = { Text("https://example.com") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("website_audit_url_input"),
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Checkbox(
                                    checked = websiteAuth,
                                    onCheckedChange = { auditViewModel.websiteAuthorized.value = it },
                                    modifier = Modifier.testTag("website_auth_checkbox"),
                                )
                                Text(
                                    text = if (isBn) {
                                        "আমি এই টার্গেটের মালিক বা প্যাসিভ চেকের লিখিত অনুমতি পেয়েছি।"
                                    } else {
                                        "I own this target or have explicit authorization for passive defensive checks."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Button(
                                onClick = auditViewModel::scanWebsite,
                                enabled = !isScanning && websiteAuth,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("run_website_scan_button"),
                            ) {
                                Icon(Icons.Rounded.Language, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(if (isBn) "প্যাসিভ অডিট শুরু করুন" else "Run Passive Check")
                            }
                        }

                        AuditScanType.FIREBASE_RULES -> {
                            Text(
                                text = if (isBn) "Firebase রুলস অ্যানালাইজার" else "Firebase Security Rules Analyzer",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            OutlinedTextField(
                                value = firebaseFile,
                                onValueChange = { auditViewModel.firebaseFileName.value = it },
                                label = { Text("firestore.rules / database.rules.json / storage.rules") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = firebaseText,
                                onValueChange = { auditViewModel.firebaseRulesInput.value = it },
                                label = { Text(if (isBn) "রুলস কনটেন্ট পেস্ট করুন" else "Paste Firebase rules content") },
                                minLines = 5,
                                maxLines = 10,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("firebase_rules_input"),
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { firebasePicker.launch(arrayOf("text/*", "application/json", "application/octet-stream")) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp),
                                ) {
                                    Icon(Icons.Rounded.FileOpen, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isBn) "ফাইল খুলুন" else "Pick File", maxLines = 1)
                                }
                                Button(
                                    onClick = auditViewModel::scanFirebaseRules,
                                    enabled = !isScanning,
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("run_firebase_scan_button"),
                                ) {
                                    Icon(Icons.Rounded.LocalFireDepartment, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isBn) "রুলস অডিট" else "Audit Rules", maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Previously Installed Apps ready to audit when APK Analyzer tab is selected
        if (activeTool == AuditScanType.APK_FILE) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = if (isBn) {
                                "আগে ইনস্টল করা অ্যাপসমূহ (${filteredInstalledApps.size})"
                            } else {
                                "Installed Apps to Audit (${filteredInstalledApps.size})"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            FilterChip(
                                selected = includeSystemApps,
                                onClick = auditViewModel::toggleIncludeSystemApps,
                                label = { Text(if (isBn) "সিস্টেম" else "System", maxLines = 1) },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("audit_include_system_chip"),
                            )
                            IconButton(
                                onClick = { auditViewModel.loadInstalledApps() },
                                enabled = !isLoadingInstalledApps,
                                modifier = Modifier.testTag("refresh_installed_apps_audit_button"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Refresh,
                                    contentDescription = if (isBn) "অ্যাপ তালিকা রিফ্রেশ" else "Refresh installed apps",
                                )
                            }
                        }
                    }

                    OutlinedTextField(
                        value = installedAppSearch,
                        onValueChange = { auditViewModel.installedAppSearch.value = it },
                        leadingIcon = { Icon(Icons.Rounded.Search, null) },
                        placeholder = {
                            Text(if (isBn) "অ্যাপের নাম বা প্যাকেজ খুঁজুন…" else "Search app name or package…")
                        },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("audit_installed_apps_search"),
                    )
                }
            }

            if (isLoadingInstalledApps) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 12.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = if (isBn) "ইনস্টলড অ্যাপ লোড হচ্ছে…" else "Loading installed apps…",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            } else if (filteredInstalledApps.isEmpty()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Text(
                            text = if (isBn) {
                                "কোনো ইনস্টল করা অ্যাপ মেলেনি। সার্চ ক্লিয়ার করুন বা System চালু করুন।"
                            } else {
                                "No installed apps matched. Clear your search or toggle System apps."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            } else {
                items(filteredInstalledApps, key = { "installed_${it.packageName}" }) { app ->
                    InstalledAppAuditCard(
                        app = app,
                        isBn = isBn,
                        isScanning = isScanning,
                        onAuditClick = { auditViewModel.scanInstalledApp(app.packageName) },
                    )
                }
            }
        }

        // Scan History
        item {
            Text(
                text = if (isBn) "সাম্প্রতিক স্ক্যান হিস্ট্রি (${recentScans.size})" else "Recent Scan History (${recentScans.size})",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }

        if (recentScans.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Text(
                        text = if (isBn) {
                            "এখনও কোনো স্ক্যান চালানো হয়নি। উপরের যেকোনো একটি অ্যানালাইজার বেছে নিয়ে আসল স্ক্যান শুরু করুন।"
                        } else {
                            "No vulnerability scans yet. Choose an analyzer above to run your first real security assessment."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(recentScans, key = { it.id }) { scan ->
                ScanHistoryCard(
                    scan = scan,
                    isBn = isBn,
                    onOpenReport = { auditViewModel.openReport(scan) },
                    onRescan = {
                        when (AuditScanType.fromString(scan.scanType)) {
                            AuditScanType.WEBSITE_API -> {
                                activeTool = AuditScanType.WEBSITE_API
                                auditViewModel.rescanWebsite(scan.targetName)
                            }
                            AuditScanType.SOURCE_CODE -> {
                                activeTool = AuditScanType.SOURCE_CODE
                                auditViewModel.sourceFileName.value = scan.targetName
                            }
                            AuditScanType.FIREBASE_RULES -> {
                                activeTool = AuditScanType.FIREBASE_RULES
                                auditViewModel.firebaseFileName.value = scan.targetName
                            }
                            AuditScanType.APK_FILE -> {
                                activeTool = AuditScanType.APK_FILE
                                if (scan.targetName.contains('.') && !scan.targetName.endsWith(".apk", ignoreCase = true)) {
                                    auditViewModel.scanInstalledApp(scan.targetName)
                                }
                            }
                        }
                    },
                    onDelete = { auditViewModel.deleteScan(scan.id) },
                )
            }
        }
    }
}

@Composable
private fun InstalledAppAuditCard(
    app: ApkSecurityAnalyzer.InstalledAppSummary,
    isBn: Boolean,
    isScanning: Boolean,
    onAuditClick: () -> Unit,
) {
    val sec = SafeGuardTheme.securityColors
    val accent = when {
        app.isDebuggable || app.highRiskPermissionCount >= 3 -> sec.malicious
        app.isSideloaded || app.highRiskPermissionCount > 0 -> sec.suspicious
        else -> MaterialTheme.colorScheme.outlineVariant
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("installed_app_audit_card_${app.packageName}"),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, accent.copy(alpha = if (app.isSideloaded || app.isDebuggable) 0.5f else 0.9f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = app.appLabel,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${app.packageName} · v${app.versionName}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = buildString {
                        append(if (app.isSideloaded) "Sideloaded" else if (app.isSystemApp) "System" else "Store")
                        append(" · SDK ${app.targetSdk}")
                        append(" · ${app.exportedActivityCount} exp. act")
                        if (app.highRiskPermissionCount > 0) append(" · ${app.highRiskPermissionCount} risk perm")
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = if (app.isSideloaded) sec.suspicious else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(10.dp))
            Button(
                onClick = onAuditClick,
                enabled = !isScanning,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("audit_installed_btn_${app.packageName}"),
            ) {
                Icon(Icons.Rounded.Security, null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text(if (isBn) "অডিট" else "Audit", maxLines = 1)
            }
        }
    }
}

@Composable
private fun ScanHistoryCard(
    scan: ScanSessionEntity,
    isBn: Boolean,
    onOpenReport: () -> Unit,
    onRescan: () -> Unit,
    onDelete: () -> Unit,
) {
    val sec = SafeGuardTheme.securityColors
    val type = AuditScanType.fromString(scan.scanType)
    val scoreColor = when {
        scan.securityScore >= 80 -> sec.safe
        scan.securityScore >= 55 -> sec.suspicious
        else -> sec.malicious
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("scan_history_card_${scan.id}"),
        shape = RoundedCornerShape(16.dp),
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isBn) type.labelBn else type.labelEn,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = scan.targetName,
                        style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = scoreColor.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, scoreColor.copy(alpha = 0.4f)),
                ) {
                    Text(
                        text = "${scan.securityScore}/100",
                        style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                        fontWeight = FontWeight.Bold,
                        color = scoreColor,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                    )
                }
            }

            Text(
                text = "C:${scan.criticalCount} · H:${scan.highCount} · M:${scan.mediumCount} · L:${scan.lowCount} · I:${scan.infoCount} · ${formatTimestamp(scan.completedAtMs)}",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Button(
                    onClick = onOpenReport,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Rounded.Description, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (isBn) "রিপোর্ট" else "Report", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onRescan,
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (isBn) "রিস্ক্যান" else "Rescan", maxLines = 1)
                }
                IconButton(onClick = onDelete) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = if (isBn) "স্ক্যান মুছুন" else "Delete scan",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
