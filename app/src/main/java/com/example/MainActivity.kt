package com.example

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.MarkEmailUnread
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Rule
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.security.InstalledAppScanner
import com.example.security.SpywareDetector
import com.example.security.ThreatNotificationHelper
import com.example.ui.AgentSettingsScreen
import com.example.ui.ApkAnalyzerScreen
import com.example.ui.AppScanScreen
import com.example.ui.AppTab
import com.example.ui.AuditHubScreen
import com.example.ui.AuditReportScreen
import com.example.ui.AuditViewModel
import com.example.ui.DomainRulesScreen
import com.example.ui.InstantWarningBanner
import com.example.ui.ProtectDashboardScreen
import com.example.ui.SafeGuardViewModel
import com.example.ui.SecondaryScreen
import com.example.ui.SecurityPrivacyScreen
import com.example.ui.SmsGuardScreen
import com.example.ui.SpyCheckScreen
import com.example.ui.theme.SafeGuardBDTheme
import com.example.ui.theme.SafeGuardTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val appContainer = (application as SafeGuardApp).container

        setContent {
            val vm: SafeGuardViewModel = viewModel(
                factory = SafeGuardViewModel.Factory(appContainer),
            )
            val auditVm: AuditViewModel = viewModel(
                factory = AuditViewModel.Factory(appContainer),
            )
            val prefs by vm.preferences.collectAsStateWithLifecycle()
            val darkTheme = when (prefs.themeMode) {
                "LIGHT" -> false
                "DARK" -> true
                else -> isSystemInDarkTheme()
            }

            SafeGuardBDTheme(darkTheme = darkTheme) {
                LaunchedEffect(intent?.getStringExtra(ThreatNotificationHelper.EXTRA_OPEN_TAB)) {
                    when (intent?.getStringExtra(ThreatNotificationHelper.EXTRA_OPEN_TAB)) {
                        "SMS" -> vm.selectTab(AppTab.SMS)
                        "APPS" -> vm.selectTab(AppTab.APPS)
                        "AUDIT" -> vm.selectTab(AppTab.AUDIT)
                    }
                }
                SafeGuardRoot(viewModel = vm, auditViewModel = auditVm)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SafeGuardRoot(
    viewModel: SafeGuardViewModel,
    auditViewModel: AuditViewModel,
) {
    val context = LocalContext.current
    val sec = SafeGuardTheme.securityColors
    val snackbarHostState = remember { SnackbarHostState() }

    val selectedTab by viewModel.selectedTab.collectAsStateWithLifecycle()
    val secondaryScreen by viewModel.secondaryScreen.collectAsStateWithLifecycle()
    val metrics by viewModel.metrics.collectAsStateWithLifecycle()
    val preferences by viewModel.preferences.collectAsStateWithLifecycle()
    val isBn = preferences.appLanguage == "BN"
    val alerts by viewModel.alerts.collectAsStateWithLifecycle()
    val unresolvedAppThreat by viewModel.latestUnresolvedAppThreat.collectAsStateWithLifecycle()
    val urlInput by viewModel.urlInput.collectAsStateWithLifecycle()
    val urlResult by viewModel.urlResult.collectAsStateWithLifecycle()
    val smsTestSender by viewModel.smsTestSender.collectAsStateWithLifecycle()
    val smsTestInput by viewModel.smsTestInput.collectAsStateWithLifecycle()
    val smsTestResult by viewModel.smsTestResult.collectAsStateWithLifecycle()
    val inboxSummary by viewModel.inboxSummary.collectAsStateWithLifecycle()
    val isScanningSms by viewModel.isScanningSms.collectAsStateWithLifecycle()
    val spyAudit by viewModel.spyAudit.collectAsStateWithLifecycle()
    val isAuditingSpyware by viewModel.isAuditingSpyware.collectAsStateWithLifecycle()
    val appReports by viewModel.appReports.collectAsStateWithLifecycle()
    val isScanningApps by viewModel.isScanningApps.collectAsStateWithLifecycle()
    val userRules by viewModel.userRules.collectAsStateWithLifecycle()
    val senderRules by viewModel.senderRules.collectAsStateWithLifecycle()
    val threatDomains by viewModel.threatDomains.collectAsStateWithLifecycle()
    val isSyncingFeed by viewModel.isSyncingFeed.collectAsStateWithLifecycle()
    val liveEvents by viewModel.liveEvents.collectAsStateWithLifecycle()
    val activeWarningBanner by viewModel.activeWarningBanner.collectAsStateWithLifecycle()
    val isAutoSimulating by viewModel.isAutoSimulating.collectAsStateWithLifecycle()
    val simulationStepLabel by viewModel.simulationStepLabel.collectAsStateWithLifecycle()
    val statusMessage by viewModel.statusMessage.collectAsStateWithLifecycle()

    val recentAuditScans by auditViewModel.recentScans.collectAsStateWithLifecycle()
    val selectedReportScan by auditViewModel.selectedScan.collectAsStateWithLifecycle()
    val selectedReportFindings by auditViewModel.selectedFindings.collectAsStateWithLifecycle()
    val activeApkAnalysis by auditViewModel.activeApkAnalysis.collectAsStateWithLifecycle()
    val activeApkSession by auditViewModel.activeApkSession.collectAsStateWithLifecycle()
    val enrichingFindingId by auditViewModel.enrichingFindingId.collectAsStateWithLifecycle()
    val auditStatusMessage by auditViewModel.statusMessage.collectAsStateWithLifecycle()
    val sessionApiKey by auditViewModel.sessionLlmApiKey.collectAsStateWithLifecycle()

    LaunchedEffect(auditStatusMessage) {
        val msg = auditStatusMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        auditViewModel.clearStatusMessage()
    }

    var showSmsDisclosureDialog by remember { mutableStateOf(false) }

    var smsPermissionGranted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED,
        )
    }

    val smsPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions(),
    ) { results ->
        smsPermissionGranted = results[Manifest.permission.RECEIVE_SMS] == true &&
            results[Manifest.permission.READ_SMS] == true
        if (smsPermissionGranted) {
            viewModel.scanSmsInbox()
        }
    }

    val notificationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { _ -> }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    LaunchedEffect(statusMessage) {
        val msg = statusMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearStatusMessage()
    }

    val openUninstall: (String) -> Unit = { pkg ->
        runCatching {
            context.startActivity(InstalledAppScanner.buildUninstallIntent(pkg))
        }
    }

    val openAppInfo: (String) -> Unit = { pkg ->
        runCatching {
            context.startActivity(InstalledAppScanner.buildAppInfoIntent(pkg))
        }
    }

    val openSettingsForFinding: (SpywareDetector.SurveillanceFinding) -> Unit = { finding ->
        val intent = when (finding.category) {
            SpywareDetector.FindingCategory.DEVICE_ADMIN ->
                Intent(Settings.ACTION_SECURITY_SETTINGS)
            SpywareDetector.FindingCategory.ACCESSIBILITY_SERVICE ->
                Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            SpywareDetector.FindingCategory.NOTIFICATION_LISTENER ->
                Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            SpywareDetector.FindingCategory.ADB_DEBUGGING ->
                Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            SpywareDetector.FindingCategory.SPY_PERMISSIONS ->
                finding.packageName?.let { InstalledAppScanner.buildAppInfoIntent(it) }
                    ?: Intent(Settings.ACTION_APPLICATION_SETTINGS)
        }.apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
        runCatching { context.startActivity(intent) }
    }

    // Auto-popup Uninstall warning dialog when a newly installed app is flagged
    val activeAppThreat = unresolvedAppThreat
    if (activeAppThreat != null && preferences.autoOpenUninstallPrompt && activeAppThreat.targetPackage != null) {
        AlertDialog(
            onDismissRequest = { viewModel.markAppThreatResolved(activeAppThreat.targetPackage) },
            icon = { Icon(Icons.Rounded.WarningAmber, null, tint = sec.malicious) },
            title = { Text(activeAppThreat.title) },
            text = {
                Text("${activeAppThreat.detail}\n\nTap Uninstall to remove this app via Android's system dialog.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pkg = activeAppThreat.targetPackage
                        viewModel.markAppThreatResolved(pkg)
                        openUninstall(pkg)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = sec.malicious),
                ) {
                    Text(stringResource(R.string.action_uninstall))
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.markAppThreatResolved(activeAppThreat.targetPackage) }) {
                    Text("Keep / Review Later")
                }
            },
        )
    }

    // Google Play-compliant Prominent Disclosure shown BEFORE requesting SMS runtime permissions
    if (showSmsDisclosureDialog) {
        AlertDialog(
            onDismissRequest = { showSmsDisclosureDialog = false },
            icon = { Icon(Icons.Rounded.MarkEmailUnread, null, tint = MaterialTheme.colorScheme.primary) },
            title = { Text("SMS Security Disclosure") },
            text = {
                Text(
                    "SafeGuard BD requests RECEIVE_SMS and READ_SMS solely to detect phishing links, APK drop lures, OTP/PIN scams, and spam senders on your device.\n\n" +
                        "• All SMS inspection runs 100% locally on your phone.\n" +
                        "• Normal/benign SMS messages are never saved or uploaded.\n" +
                        "• Only flagged threat alerts are stored locally so you can review or block senders.\n\n" +
                        "You can deny this permission and still use the URL scanner, Spyware check, and App scanner."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSmsDisclosureDialog = false
                        viewModel.acceptSmsDisclosure()
                        smsPermissionLauncher.launch(
                            arrayOf(
                                Manifest.permission.RECEIVE_SMS,
                                Manifest.permission.READ_SMS,
                            ),
                        )
                    },
                    modifier = Modifier.testTag("sms_disclosure_agree_button"),
                ) {
                    Text("Agree & Continue")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showSmsDisclosureDialog = false },
                    modifier = Modifier.testTag("sms_disclosure_cancel_button"),
                ) {
                    Text("Not Now")
                }
            },
        )
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 840.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                if (secondaryScreen == SecondaryScreen.None && selectedReportScan == null && activeApkAnalysis == null) {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.background,
                        ),
                        title = {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Shield,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(24.dp),
                                )
                                Column {
                                    Text(
                                        text = stringResource(R.string.app_name),
                                        style = MaterialTheme.typography.titleLarge,
                                        color = MaterialTheme.colorScheme.onBackground,
                                    )
                                    Text(
                                        text = "SPR IT ZONE · ${if (isBn) selectedTab.labelBn else selectedTab.label}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        },
                        actions = {
                            IconButton(
                                onClick = viewModel::openRules,
                                modifier = Modifier.testTag("top_rules_button"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Rule,
                                    contentDescription = if (isBn) "রুলস ও থ্রেট ডেটাবেস" else "Domain and sender rules",
                                )
                            }
                            IconButton(
                                onClick = viewModel::openSettings,
                                modifier = Modifier.testTag("top_settings_button"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Settings,
                                    contentDescription = if (isBn) "সেটিংস ও AI এজেন্ট" else "Settings and AI agent",
                                )
                            }
                            IconButton(
                                onClick = viewModel::openSecurityPrivacy,
                                modifier = Modifier.testTag("top_privacy_button"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Policy,
                                    contentDescription = stringResource(R.string.cd_privacy_info),
                                )
                            }
                        },
                    )
                }
            },
            bottomBar = {
                if (!useRail && secondaryScreen == SecondaryScreen.None && selectedReportScan == null && activeApkAnalysis == null) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                        AppTab.entries.forEach { tab ->
                            val selected = selectedTab == tab
                            val tabLabel = if (isBn) tab.labelBn else tab.label
                            NavigationBarItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(tab) },
                                icon = { Icon(tabIcon(tab, selected), contentDescription = tabLabel) },
                                label = { Text(tabLabel, maxLines = 1) },
                                modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}"),
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                if (useRail && secondaryScreen == SecondaryScreen.None && selectedReportScan == null && activeApkAnalysis == null) {
                    NavigationRail(
                        modifier = Modifier.fillMaxHeight(),
                        containerColor = MaterialTheme.colorScheme.surface,
                    ) {
                        AppTab.entries.forEach { tab ->
                            val selected = selectedTab == tab
                            val tabLabel = if (isBn) tab.labelBn else tab.label
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(tab) },
                                icon = { Icon(tabIcon(tab, selected), contentDescription = tabLabel) },
                                label = { Text(tabLabel) },
                                modifier = Modifier.testTag("rail_tab_${tab.name.lowercase()}"),
                            )
                        }
                    }
                }

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxSize(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    InstantWarningBanner(
                        event = activeWarningBanner,
                        showOpenMonitorButton = selectedTab != AppTab.SMS || secondaryScreen != SecondaryScreen.None,
                        onBlockSender = viewModel::blockSenderFromBanner,
                        onOpenMonitor = {
                            auditViewModel.closeReport()
                            viewModel.selectTab(AppTab.SMS)
                        },
                        onDismiss = viewModel::dismissWarningBanner,
                        modifier = Modifier.widthIn(max = 760.dp),
                    )

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        val bodyModifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 760.dp)
                            .fillMaxHeight()

                        val openScan = selectedReportScan
                        val openApk = activeApkAnalysis
                        when {
                            openScan != null -> AuditReportScreen(
                                scan = openScan,
                                findings = selectedReportFindings,
                                enrichingFindingId = enrichingFindingId,
                                isBn = isBn,
                                onBack = auditViewModel::closeReport,
                                onEnrichFinding = { finding ->
                                    auditViewModel.enrichFindingWithAi(finding, preferences.appLanguage)
                                },
                                onExport = { uri, format ->
                                    auditViewModel.exportReport(context, uri, format)
                                },
                                modifier = bodyModifier,
                            )
                            openApk != null -> ApkAnalyzerScreen(
                                analysis = openApk,
                                savedSession = activeApkSession,
                                isBn = isBn,
                                onBack = auditViewModel::closeApkAnalyzer,
                                onOpenFullReport = auditViewModel::openReportFromApkAnalyzer,
                                onOpenAppInfo = openAppInfo,
                                onUninstallPackage = openUninstall,
                                modifier = bodyModifier,
                            )
                            secondaryScreen == SecondaryScreen.SecurityPrivacy -> SecurityPrivacyScreen(
                                onBack = viewModel::closeSecondaryScreen,
                                modifier = bodyModifier,
                            )
                            secondaryScreen == SecondaryScreen.Settings -> AgentSettingsScreen(
                                preferences = preferences,
                                sessionApiKey = sessionApiKey,
                                onLanguageChange = viewModel::setAppLanguage,
                                onThemeModeChange = viewModel::setThemeMode,
                                onSaveLlmConfig = auditViewModel::saveLlmConfig,
                                onSessionApiKeyChange = auditViewModel::updateSessionLlmApiKey,
                                onOpenRules = viewModel::openRules,
                                onOpenPrivacy = viewModel::openSecurityPrivacy,
                                onBack = viewModel::closeSecondaryScreen,
                                modifier = bodyModifier,
                            )
                            secondaryScreen == SecondaryScreen.Rules -> {
                                BackHandler(onBack = viewModel::closeSecondaryScreen)
                                Scaffold(
                                    modifier = bodyModifier,
                                    containerColor = MaterialTheme.colorScheme.background,
                                    topBar = {
                                        TopAppBar(
                                            navigationIcon = {
                                                IconButton(onClick = viewModel::closeSecondaryScreen) {
                                                    Icon(
                                                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                                        contentDescription = if (isBn) "পিছনে যান" else "Back",
                                                    )
                                                }
                                            },
                                            title = {
                                                Text(if (isBn) "ডোমেইন, সেন্ডার রুলস ও থ্রেট DB" else "Rules & Threat DB")
                                            },
                                        )
                                    },
                                ) { rulesPadding ->
                                    DomainRulesScreen(
                                        userRules = userRules,
                                        senderRules = senderRules,
                                        threatDomains = threatDomains,
                                        alerts = alerts,
                                        preferences = preferences,
                                        isSyncingFeed = isSyncingFeed,
                                        onAddRule = viewModel::addUserRule,
                                        onDeleteRule = viewModel::deleteUserRule,
                                        onAddSenderRule = viewModel::addSenderRule,
                                        onDeleteSenderRule = viewModel::deleteSenderRule,
                                        onSyncFeed = viewModel::syncFromCustomFeed,
                                        onRetentionChange = viewModel::setRetentionDays,
                                        onClearAlerts = viewModel::clearAlerts,
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(rulesPadding),
                                    )
                                }
                            }
                            else -> when (selectedTab) {
                                AppTab.PROTECT -> ProtectDashboardScreen(
                                    metrics = metrics,
                                    spyAudit = spyAudit,
                                    alerts = alerts,
                                    urlInput = urlInput,
                                    urlResult = urlResult,
                                    smsPermissionGranted = smsPermissionGranted,
                                    recentAuditScans = recentAuditScans,
                                    isBn = isBn,
                                    onUrlInputChange = viewModel::updateUrlInput,
                                    onScanUrlClick = viewModel::scanUrl,
                                    onGoToAudit = { viewModel.selectTab(AppTab.AUDIT) },
                                    onGoToSms = { viewModel.selectTab(AppTab.SMS) },
                                    onGoToSpyCheck = {
                                        viewModel.selectTab(AppTab.SPY)
                                        viewModel.runSpywareAudit()
                                    },
                                    onGoToAppScan = {
                                        viewModel.selectTab(AppTab.APPS)
                                        viewModel.scanInstalledApps()
                                    },
                                    onUninstallPackage = openUninstall,
                                    modifier = bodyModifier,
                                )
                                AppTab.AUDIT -> AuditHubScreen(
                                    auditViewModel = auditViewModel,
                                    isBn = isBn,
                                    modifier = bodyModifier,
                                )
                                AppTab.SMS -> SmsGuardScreen(
                                    smsPermissionGranted = smsPermissionGranted,
                                    metrics = metrics,
                                    preferences = preferences,
                                    isScanningInbox = isScanningSms,
                                    inboxSummary = inboxSummary,
                                    liveEvents = liveEvents,
                                    isAutoSimulating = isAutoSimulating,
                                    simulationStepLabel = simulationStepLabel,
                                    smsAlerts = alerts,
                                    testSender = smsTestSender,
                                    testBody = smsTestInput,
                                    testResult = smsTestResult,
                                    onRequestSmsPermission = {
                                        if (!preferences.smsDisclosureAccepted) {
                                            showSmsDisclosureDialog = true
                                        } else {
                                            smsPermissionLauncher.launch(
                                                arrayOf(
                                                    Manifest.permission.RECEIVE_SMS,
                                                    Manifest.permission.READ_SMS,
                                                ),
                                            )
                                        }
                                    },
                                    onScanInboxClick = viewModel::scanSmsInbox,
                                    onToggleAutoScan = viewModel::toggleSmsAutoScan,
                                    onSimulateScenario = { scenario ->
                                        viewModel.simulateIncomingSms(context, scenario)
                                    },
                                    onToggleAutoSimulation = {
                                        viewModel.toggleAutoSimulation(context)
                                    },
                                    onClearLiveFeed = viewModel::clearLiveFeed,
                                    onTestSenderChange = viewModel::updateSmsTestSender,
                                    onTestBodyChange = viewModel::updateSmsTestInput,
                                    onAnalyzeSampleSms = viewModel::analyzeSampleSms,
                                    onAddSenderRule = { sender, ruleType ->
                                        viewModel.addSenderRule(sender, ruleType)
                                    },
                                    modifier = bodyModifier,
                                )
                                AppTab.SPY -> SpyCheckScreen(
                                    audit = spyAudit,
                                    isAuditing = isAuditingSpyware,
                                    onRunAudit = { viewModel.runSpywareAudit(silent = false) },
                                    onOpenSettingsForFinding = openSettingsForFinding,
                                    onUninstallPackage = openUninstall,
                                    modifier = bodyModifier,
                                )
                                AppTab.APPS -> AppScanScreen(
                                    reports = appReports,
                                    isScanning = isScanningApps,
                                    preferences = preferences,
                                    onScanApps = viewModel::scanInstalledApps,
                                    onToggleAutoScan = viewModel::toggleAppAutoScan,
                                    onToggleAutoUninstallPrompt = viewModel::toggleAutoUninstallPrompt,
                                    onUninstallPackage = openUninstall,
                                    onOpenAppInfo = openAppInfo,
                                    onAuditManifest = { pkg ->
                                        viewModel.selectTab(AppTab.AUDIT)
                                        auditViewModel.scanInstalledApp(pkg)
                                    },
                                    modifier = bodyModifier,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun tabIcon(tab: AppTab, selected: Boolean) = when (tab) {
    AppTab.PROTECT -> if (selected) Icons.Rounded.Shield else Icons.Outlined.Shield
    AppTab.AUDIT -> if (selected) Icons.Rounded.BugReport else Icons.Outlined.BugReport
    AppTab.SMS -> if (selected) Icons.Rounded.MarkEmailUnread else Icons.Outlined.MarkEmailUnread
    AppTab.SPY -> if (selected) Icons.Rounded.Visibility else Icons.Outlined.Visibility
    AppTab.APPS -> if (selected) Icons.Rounded.Apps else Icons.Outlined.Apps
}
