package com.example.ui

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.AppContainer
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityMetricsEntity
import com.example.data.local.SecurityPreferencesEntity
import com.example.data.local.SenderRuleEntity
import com.example.data.local.ThreatDomainEntity
import com.example.data.local.UserDomainRuleEntity
import com.example.security.FeedUpdateResult
import com.example.security.HttpJsonThreatFeedProvider
import com.example.security.InstalledAppScanner
import com.example.security.LiveSmsMonitorBus
import com.example.security.SecurityRepository
import com.example.security.SmsInboxScanner
import com.example.security.SmsMonitorEvent
import com.example.security.SmsPhishingAnalyzer
import com.example.security.SmsSimulationScenario
import com.example.security.SmsSimulationScenarios
import com.example.security.SpywareDetector
import com.example.security.ThreatNotificationHelper
import com.example.security.UrlPhishingScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class AppTab(val label: String, val labelBn: String) {
    PROTECT("Protect", "সুরক্ষা"),
    AUDIT("Audit", "অডিট"),
    SMS("SMS", "SMS"),
    SPY("Spy Check", "স্পাই চেক"),
    APPS("Apps", "অ্যাপস"),
}

sealed class SecondaryScreen {
    data object None : SecondaryScreen()
    data object SecurityPrivacy : SecondaryScreen()
    data object Rules : SecondaryScreen()
    data object Settings : SecondaryScreen()
}

class SafeGuardViewModel(
    private val container: AppContainer,
) : ViewModel() {

    private val _selectedTab = MutableStateFlow(AppTab.PROTECT)
    val selectedTab: StateFlow<AppTab> = _selectedTab.asStateFlow()

    private val _secondaryScreen = MutableStateFlow<SecondaryScreen>(SecondaryScreen.None)
    val secondaryScreen: StateFlow<SecondaryScreen> = _secondaryScreen.asStateFlow()

    private val _urlInput = MutableStateFlow("")
    val urlInput: StateFlow<String> = _urlInput.asStateFlow()

    private val _urlResult = MutableStateFlow<UrlPhishingScanner.ScanResult?>(null)
    val urlResult: StateFlow<UrlPhishingScanner.ScanResult?> = _urlResult.asStateFlow()

    private val _smsTestInput = MutableStateFlow("")
    val smsTestInput: StateFlow<String> = _smsTestInput.asStateFlow()

    private val _smsTestSender = MutableStateFlow("+8801700000000")
    val smsTestSender: StateFlow<String> = _smsTestSender.asStateFlow()

    private val _smsTestResult = MutableStateFlow<SmsPhishingAnalyzer.SmsScanResult?>(null)
    val smsTestResult: StateFlow<SmsPhishingAnalyzer.SmsScanResult?> = _smsTestResult.asStateFlow()

    private val _inboxSummary = MutableStateFlow<SmsInboxScanner.InboxScanSummary?>(null)
    val inboxSummary: StateFlow<SmsInboxScanner.InboxScanSummary?> = _inboxSummary.asStateFlow()

    private val _isScanningSms = MutableStateFlow(false)
    val isScanningSms: StateFlow<Boolean> = _isScanningSms.asStateFlow()

    private val _spyAudit = MutableStateFlow<SpywareDetector.AuditReport?>(null)
    val spyAudit: StateFlow<SpywareDetector.AuditReport?> = _spyAudit.asStateFlow()

    private val _isAuditingSpyware = MutableStateFlow(false)
    val isAuditingSpyware: StateFlow<Boolean> = _isAuditingSpyware.asStateFlow()

    private val _appReports = MutableStateFlow<List<InstalledAppScanner.AppScanReport>>(emptyList())
    val appReports: StateFlow<List<InstalledAppScanner.AppScanReport>> = _appReports.asStateFlow()

    private val _isScanningApps = MutableStateFlow(false)
    val isScanningApps: StateFlow<Boolean> = _isScanningApps.asStateFlow()

    private val _isSyncingFeed = MutableStateFlow(false)
    val isSyncingFeed: StateFlow<Boolean> = _isSyncingFeed.asStateFlow()

    private val _liveEvents = MutableStateFlow<List<SmsMonitorEvent>>(emptyList())
    val liveEvents: StateFlow<List<SmsMonitorEvent>> = _liveEvents.asStateFlow()

    private val _activeWarningBanner = MutableStateFlow<SmsMonitorEvent?>(null)
    val activeWarningBanner: StateFlow<SmsMonitorEvent?> = _activeWarningBanner.asStateFlow()

    private val _isAutoSimulating = MutableStateFlow(false)
    val isAutoSimulating: StateFlow<Boolean> = _isAutoSimulating.asStateFlow()

    private val _simulationStepLabel = MutableStateFlow<String?>(null)
    val simulationStepLabel: StateFlow<String?> = _simulationStepLabel.asStateFlow()

    private var simulationJob: Job? = null

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    val metrics: StateFlow<SecurityMetricsEntity> = container.securityRepository.metricsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), SecurityMetricsEntity())

    val preferences: StateFlow<SecurityPreferencesEntity> = container.securityRepository.preferencesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), SecurityPreferencesEntity())

    val alerts: StateFlow<List<SecurityAlertEntity>> = container.securityRepository.alertsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val latestUnresolvedAppThreat: StateFlow<SecurityAlertEntity?> =
        container.securityRepository.latestUnresolvedAppThreatFlow
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val userRules: StateFlow<List<UserDomainRuleEntity>> = container.securityRepository.userRulesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val senderRules: StateFlow<List<SenderRuleEntity>> = container.securityRepository.senderRulesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val threatDomains: StateFlow<List<ThreatDomainEntity>> = container.securityRepository.threatDomainsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    init {
        viewModelScope.launch {
            container.securityRepository.ensureSeededAndLoadRules()
            launch {
                container.securityRepository.observeAndSyncEngines().collectLatest {}
            }
            launch {
                LiveSmsMonitorBus.events.collect { event ->
                    _liveEvents.value = (listOf(event) + _liveEvents.value).take(25)
                    if (event.result.shouldAlert) {
                        _activeWarningBanner.value = event
                    }
                }
            }
            runSpywareAudit(silent = true)
        }
    }

    override fun onCleared() {
        simulationJob?.cancel()
        super.onCleared()
    }

    fun selectTab(tab: AppTab) {
        _selectedTab.value = tab
        _secondaryScreen.value = SecondaryScreen.None
    }

    fun openSecurityPrivacy() {
        _secondaryScreen.value = SecondaryScreen.SecurityPrivacy
    }

    fun openRules() {
        _secondaryScreen.value = SecondaryScreen.Rules
    }

    fun openSettings() {
        _secondaryScreen.value = SecondaryScreen.Settings
    }

    fun closeSecondaryScreen() {
        _secondaryScreen.value = SecondaryScreen.None
    }

    fun setAppLanguage(lang: String) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(appLanguage = lang) }
        }
    }

    fun setThemeMode(mode: String) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(themeMode = mode) }
        }
    }

    fun clearStatusMessage() {
        _statusMessage.value = null
    }

    fun acceptSmsDisclosure() {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(smsDisclosureAccepted = true) }
        }
    }

    // ---------- URL SCANNER ----------

    fun updateUrlInput(value: String) {
        _urlInput.value = value
    }

    fun scanUrl(overrideUrl: String? = null) {
        val target = (overrideUrl ?: _urlInput.value).trim()
        if (overrideUrl != null) _urlInput.value = overrideUrl
        viewModelScope.launch {
            container.securityRepository.ensureSeededAndLoadRules()
            val result = container.urlScanner.scan(target)
            _urlResult.value = result
            container.securityRepository.recordUrlScanned()
            container.securityRepository.saveUrlThreat(result)
        }
    }

    // ---------- SMS GUARD ----------

    fun updateSmsTestSender(sender: String) {
        _smsTestSender.value = sender
    }

    fun updateSmsTestInput(body: String) {
        _smsTestInput.value = body
    }

    fun analyzeSampleSms(overrideBody: String? = null) {
        val body = (overrideBody ?: _smsTestInput.value).trim()
        if (overrideBody != null) _smsTestInput.value = overrideBody
        if (body.isEmpty()) {
            _statusMessage.value = "Paste an SMS message to inspect."
            return
        }
        viewModelScope.launch {
            container.securityRepository.ensureSeededAndLoadRules()
            val result = container.smsAnalyzer.analyze(_smsTestSender.value, body)
            _smsTestResult.value = result
            container.securityRepository.recordSmsScanned(result.shouldAlert)
            if (result.shouldAlert) {
                container.securityRepository.saveSmsThreat(result)
                _statusMessage.value = "Alert recorded (${result.riskScore}/100)."
            } else {
                _statusMessage.value = "Message appears safe."
            }
        }
    }

    fun scanSmsInbox() {
        viewModelScope.launch {
            _isScanningSms.value = true
            try {
                container.securityRepository.ensureSeededAndLoadRules()
                val summary = withContext(Dispatchers.IO) {
                    container.smsInboxScanner.scanRecentInbox(limit = 150)
                }
                _inboxSummary.value = summary
                if (!summary.permissionGranted) {
                    _statusMessage.value = "Grant SMS permission to scan your inbox locally."
                } else {
                    summary.flaggedMessages.forEach { msg ->
                        container.securityRepository.saveSmsThreat(msg)
                    }
                    _statusMessage.value =
                        "Scanned ${summary.totalScanned} SMS · ${summary.flaggedMessages.size} threat(s) found."
                }
            } finally {
                _isScanningSms.value = false
            }
        }
    }

    fun toggleSmsAutoScan(enabled: Boolean) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(smsAutoScanEnabled = enabled) }
        }
    }

    // ---------- LIVE MONITORING & AUTOMATED RECEIVER SIMULATION ----------

    fun dismissWarningBanner() {
        _activeWarningBanner.value = null
    }

    fun clearLiveFeed() {
        _liveEvents.value = emptyList()
    }

    fun blockSenderFromBanner(sender: String) {
        addSenderRule(sender, SecurityRepository.RULE_BLACKLIST, "Blocked from instant warning banner")
        _activeWarningBanner.value = null
    }

    fun simulateIncomingSms(context: Context, scenario: SmsSimulationScenario) {
        val appContext = context.applicationContext
        viewModelScope.launch {
            runReceiverSimulationStep(appContext, scenario)
        }
    }

    fun toggleAutoSimulation(context: Context) {
        if (_isAutoSimulating.value) {
            stopAutoSimulation()
            return
        }
        val appContext = context.applicationContext
        _isAutoSimulating.value = true
        simulationJob = viewModelScope.launch {
            try {
                for ((index, scenario) in SmsSimulationScenarios.all.withIndex()) {
                    _simulationStepLabel.value =
                        "Step ${index + 1}/${SmsSimulationScenarios.all.size}: ${scenario.title}"
                    runReceiverSimulationStep(appContext, scenario)
                    if (index < SmsSimulationScenarios.all.lastIndex) {
                        delay(2600L)
                    }
                }
                _statusMessage.value = "Automated SMS receiver simulation completed."
            } finally {
                _isAutoSimulating.value = false
                _simulationStepLabel.value = null
            }
        }
    }

    fun stopAutoSimulation() {
        simulationJob?.cancel()
        simulationJob = null
        _isAutoSimulating.value = false
        _simulationStepLabel.value = null
    }

    private suspend fun runReceiverSimulationStep(
        appContext: Context,
        scenario: SmsSimulationScenario,
    ) {
        container.securityRepository.ensureSeededAndLoadRules()
        val result = container.smsAnalyzer.analyze(
            sender = scenario.sender,
            body = scenario.body,
            timestampMs = System.currentTimeMillis(),
        )
        container.securityRepository.recordSmsScanned(result.shouldAlert)
        LiveSmsMonitorBus.emit(
            sender = scenario.sender,
            body = scenario.body,
            result = result,
            isSimulated = true,
            label = scenario.title,
        )
        if (result.shouldAlert) {
            container.securityRepository.saveSmsThreat(result)
            ThreatNotificationHelper.notifySmsThreat(appContext, result)
        } else {
            _statusMessage.value = "Simulated safe SMS cleared (${scenario.sender})."
        }
    }

    // ---------- SPYWARE ("NOJORDARI") CHECK ----------

    fun runSpywareAudit(silent: Boolean = false) {
        viewModelScope.launch {
            _isAuditingSpyware.value = true
            try {
                val report = withContext(Dispatchers.IO) {
                    container.spywareDetector.runAudit()
                }
                _spyAudit.value = report
                container.securityRepository.markSpyAuditCompleted(report.checkedAtMs)
                if (!silent) {
                    _statusMessage.value = if (report.findings.isEmpty()) {
                        "Surveillance check clear."
                    } else {
                        "Found ${report.findings.size} indicator(s) to review."
                    }
                }
            } finally {
                _isAuditingSpyware.value = false
            }
        }
    }

    // ---------- INSTALLED APP SCANNER ----------

    fun scanInstalledApps() {
        viewModelScope.launch {
            _isScanningApps.value = true
            try {
                container.securityRepository.ensureSeededAndLoadRules()
                val reports = withContext(Dispatchers.IO) {
                    container.appScanner.scanAllInstalledUserApps()
                }
                _appReports.value = reports
                val flagged = reports.filter { it.shouldRecommendUninstall }
                container.securityRepository.recordBatchAppsScanned(reports.size, flagged.size)
                flagged.forEach { report ->
                    container.securityRepository.saveAppThreat(report)
                }
                _statusMessage.value = "Scanned ${reports.size} installed app(s) · ${flagged.size} flagged."
            } finally {
                _isScanningApps.value = false
            }
        }
    }

    fun toggleAppAutoScan(enabled: Boolean) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(appAutoScanEnabled = enabled) }
        }
    }

    fun toggleAutoUninstallPrompt(enabled: Boolean) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(autoOpenUninstallPrompt = enabled) }
        }
    }

    fun markAppThreatResolved(packageName: String) {
        viewModelScope.launch {
            container.securityRepository.markAppAlertResolved(packageName)
        }
    }

    // ---------- CUSTOM HTTPS THREAT FEED (FIREBASE-FREE) ----------

    fun syncFromCustomFeed(url: String) {
        val trimmed = url.trim()
        viewModelScope.launch {
            _isSyncingFeed.value = true
            try {
                container.securityRepository.updatePreferences { it.copy(customThreatFeedUrl = trimmed) }
                val provider = HttpJsonThreatFeedProvider(trimmed)
                when (val result = container.securityRepository.updateFromThreatFeed(provider)) {
                    is FeedUpdateResult.Success -> {
                        _statusMessage.value =
                            "Threat DB updated to v${result.payload.version} (${result.importedCount} entries)."
                    }
                    is FeedUpdateResult.Failure -> {
                        _statusMessage.value = result.reason
                    }
                }
            } finally {
                _isSyncingFeed.value = false
            }
        }
    }

    // ---------- DOMAIN & SENDER RULES ----------

    fun addUserRule(domain: String, ruleType: String, note: String = "") {
        viewModelScope.launch {
            val result = container.securityRepository.addOrUpdateUserRule(domain, ruleType, note)
            result.onSuccess { normalized ->
                _statusMessage.value = "Added $normalized to domain ${ruleType.lowercase()}."
            }.onFailure { err ->
                _statusMessage.value = err.message ?: "Invalid domain."
            }
        }
    }

    fun deleteUserRule(domain: String) {
        viewModelScope.launch {
            container.securityRepository.deleteUserRule(domain)
            _statusMessage.value = "Removed domain rule for $domain."
        }
    }

    fun addSenderRule(sender: String, ruleType: String, note: String = "") {
        viewModelScope.launch {
            val result = container.securityRepository.addOrUpdateSenderRule(sender, ruleType, note)
            result.onSuccess { normalized ->
                _statusMessage.value = "Added sender $normalized to ${ruleType.lowercase()}."
            }.onFailure { err ->
                _statusMessage.value = err.message ?: "Invalid sender."
            }
        }
    }

    fun deleteSenderRule(sender: String) {
        viewModelScope.launch {
            container.securityRepository.deleteSenderRule(sender)
            _statusMessage.value = "Removed sender rule for $sender."
        }
    }

    fun clearAlerts() {
        viewModelScope.launch {
            container.securityRepository.clearAlerts()
            _statusMessage.value = "Alert history cleared."
        }
    }

    fun setRetentionDays(days: Int) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences { it.copy(historyRetentionDays = days) }
            val pruned = container.securityRepository.pruneExpiredAlerts()
            _statusMessage.value = "Retention set to $days days ($pruned expired alert(s) removed)."
        }
    }

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return SafeGuardViewModel(container) as T
        }
    }
}
