package com.example.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.AppContainer
import com.example.audit.ApkSecurityAnalyzer
import com.example.audit.AuditAnalysisOutput
import com.example.audit.AuditScanType
import com.example.audit.AuditScoring
import com.example.audit.PluggableLlmAdvisor
import com.example.audit.ReportExporter
import com.example.audit.SourceLanguage
import com.example.data.local.ScanSessionEntity
import com.example.data.local.VulnerabilityFindingEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Dedicated ViewModel for the SafeGuard BD AI Security Agent (SPR IT ZONE)
 * universal vulnerability scanning hub, reports, rescan comparisons, and
 * pluggable LLM remediation advisor.
 */
class AuditViewModel(
    private val container: AppContainer,
) : ViewModel() {

    private val auditDao = container.database.auditScanDao()

    val recentScans: StateFlow<List<ScanSessionEntity>> = auditDao.observeRecentScans(100)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val allFindings: StateFlow<List<VulnerabilityFindingEntity>> = auditDao.observeAllFindings()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _selectedScan = MutableStateFlow<ScanSessionEntity?>(null)
    val selectedScan: StateFlow<ScanSessionEntity?> = _selectedScan.asStateFlow()

    private val _selectedFindings = MutableStateFlow<List<VulnerabilityFindingEntity>>(emptyList())
    val selectedFindings: StateFlow<List<VulnerabilityFindingEntity>> = _selectedFindings.asStateFlow()

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    private val _scanProgress = MutableStateFlow<String?>(null)
    val scanProgress: StateFlow<String?> = _scanProgress.asStateFlow()

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    private val _enrichingFindingId = MutableStateFlow<Long?>(null)
    val enrichingFindingId: StateFlow<Long?> = _enrichingFindingId.asStateFlow()

    // Session-only API key (never written to disk or hardcoded)
    private val _sessionLlmApiKey = MutableStateFlow("")
    val sessionLlmApiKey: StateFlow<String> = _sessionLlmApiKey.asStateFlow()

    // APK Analyzer & installed apps state
    private val _installedApps = MutableStateFlow<List<ApkSecurityAnalyzer.InstalledAppSummary>>(emptyList())
    val installedApps: StateFlow<List<ApkSecurityAnalyzer.InstalledAppSummary>> = _installedApps.asStateFlow()

    private val _isLoadingInstalledApps = MutableStateFlow(false)
    val isLoadingInstalledApps: StateFlow<Boolean> = _isLoadingInstalledApps.asStateFlow()

    val installedAppSearch = MutableStateFlow("")

    private val _includeSystemApps = MutableStateFlow(false)
    val includeSystemApps: StateFlow<Boolean> = _includeSystemApps.asStateFlow()

    private val _activeApkAnalysis = MutableStateFlow<ApkSecurityAnalyzer.ApkDetailedAnalysis?>(null)
    val activeApkAnalysis: StateFlow<ApkSecurityAnalyzer.ApkDetailedAnalysis?> = _activeApkAnalysis.asStateFlow()

    private val _activeApkSession = MutableStateFlow<ScanSessionEntity?>(null)
    val activeApkSession: StateFlow<ScanSessionEntity?> = _activeApkSession.asStateFlow()

    // Form state
    val sourceFileName = MutableStateFlow("SampleController.kt")
    val sourceCodeInput = MutableStateFlow("")
    val sourceLanguage = MutableStateFlow(SourceLanguage.AUTO)
    val websiteUrlInput = MutableStateFlow("")
    val websiteAuthorized = MutableStateFlow(false)
    val firebaseFileName = MutableStateFlow("firestore.rules")
    val firebaseRulesInput = MutableStateFlow("")

    fun clearStatusMessage() {
        _statusMessage.value = null
    }

    fun updateSessionLlmApiKey(key: String) {
        _sessionLlmApiKey.value = key
    }

    fun saveLlmConfig(endpoint: String, model: String) {
        viewModelScope.launch {
            container.securityRepository.updatePreferences {
                it.copy(
                    llmEndpointUrl = endpoint.trim(),
                    llmModelName = model.trim().ifBlank { "gpt-4o-mini" },
                )
            }
            _statusMessage.value = "LLM provider settings saved (API key stays in memory only)."
        }
    }

    fun openReport(scan: ScanSessionEntity) {
        _selectedScan.value = scan
        viewModelScope.launch {
            _selectedFindings.value = auditDao.getFindingsForScan(scan.id)
        }
    }

    fun closeReport() {
        _selectedScan.value = null
        _selectedFindings.value = emptyList()
    }

    fun deleteScan(scanId: Long) {
        viewModelScope.launch {
            auditDao.deleteFindingsForScan(scanId)
            auditDao.deleteScan(scanId)
            if (_selectedScan.value?.id == scanId) closeReport()
            _statusMessage.value = "Scan report deleted."
        }
    }

    fun loadInstalledApps(includeSystem: Boolean = _includeSystemApps.value) {
        _includeSystemApps.value = includeSystem
        viewModelScope.launch {
            _isLoadingInstalledApps.value = true
            try {
                _installedApps.value = withContext(Dispatchers.IO) {
                    container.apkSecurityAnalyzer.loadInstalledApps(includeSystemApps = includeSystem)
                }
            } catch (e: Exception) {
                _statusMessage.value = "Could not load installed apps: ${e.message}"
            } finally {
                _isLoadingInstalledApps.value = false
            }
        }
    }

    fun toggleIncludeSystemApps() {
        loadInstalledApps(includeSystem = !_includeSystemApps.value)
    }

    fun closeApkAnalyzer() {
        _activeApkAnalysis.value = null
        _activeApkSession.value = null
    }

    fun openReportFromApkAnalyzer() {
        val session = _activeApkSession.value ?: return
        _activeApkAnalysis.value = null
        openReport(session)
    }

    fun scanInstalledApp(packageName: String) {
        viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = "Inspecting $packageName…"
            try {
                val detailed = withContext(Dispatchers.IO) {
                    container.apkSecurityAnalyzer.analyzeInstalledPackageDetailed(packageName) { step ->
                        _scanProgress.value = step
                    }
                }
                val savedScan = persistScanOnly(detailed.output)
                _activeApkSession.value = savedScan
                _activeApkAnalysis.value = detailed
            } catch (e: Exception) {
                _statusMessage.value = "Installed app audit failed: ${e.message}"
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
            }
        }
    }

    fun scanApkUri(context: Context, uri: Uri) {
        val displayName = resolveDisplayName(context, uri) ?: "selected-app.apk"
        viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = "Preparing APK analysis…"
            try {
                val detailed = withContext(Dispatchers.IO) {
                    container.apkSecurityAnalyzer.analyzeApkUriDetailed(uri, displayName) { step ->
                        _scanProgress.value = step
                    }
                }
                val savedScan = persistScanOnly(detailed.output)
                _activeApkSession.value = savedScan
                _activeApkAnalysis.value = detailed
            } catch (e: Exception) {
                _statusMessage.value = "APK scan failed: ${e.message}"
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
            }
        }
    }

    fun scanSourceCode() {
        val code = sourceCodeInput.value.trim()
        if (code.isEmpty()) {
            _statusMessage.value = "Paste source code or pick a file to analyze."
            return
        }
        viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = "Running static code rules…"
            try {
                val output = withContext(Dispatchers.Default) {
                    container.sourceCodeAnalyzer.analyzeCode(
                        code = code,
                        fileName = sourceFileName.value.trim().ifBlank { "snippet.txt" },
                        language = sourceLanguage.value,
                    )
                }
                persistAndOpen(output)
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
            }
        }
    }

    fun loadTextFromUri(context: Context, uri: Uri, forFirebase: Boolean) {
        val name = resolveDisplayName(context, uri)
        viewModelScope.launch {
            val content = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { reader ->
                        val text = reader.readText()
                        if (text.length > 300_000) text.take(300_000) else text
                    }
                }.getOrNull()
            }
            if (content.isNullOrBlank()) {
                _statusMessage.value = "Could not read text from selected file."
            } else if (forFirebase) {
                if (name != null) firebaseFileName.value = name
                firebaseRulesInput.value = content
                _statusMessage.value = "Loaded ${name ?: "rules file"}."
            } else {
                if (name != null) sourceFileName.value = name
                sourceCodeInput.value = content
                _statusMessage.value = "Loaded ${name ?: "source file"}."
            }
        }
    }

    fun scanWebsite() {
        val target = websiteUrlInput.value.trim()
        if (!websiteAuthorized.value) {
            _statusMessage.value = "Confirm authorization before scanning any website or API."
            return
        }
        if (target.isEmpty()) {
            _statusMessage.value = "Enter an authorized http(s) URL."
            return
        }
        viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = "Running passive TLS & header checks…"
            try {
                val output = container.websiteSecurityAnalyzer.analyzeTarget(
                    rawUrl = target,
                    authorizedConfirmed = websiteAuthorized.value,
                ) { step ->
                    _scanProgress.value = step
                }
                persistAndOpen(output)
            } catch (e: Exception) {
                _statusMessage.value = "Website check failed: ${e.message}"
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
            }
        }
    }

    fun rescanWebsite(targetUrl: String) {
        websiteUrlInput.value = targetUrl
        if (!websiteAuthorized.value) {
            _statusMessage.value = "Confirm authorization on the Website tab before rescanning."
            return
        }
        scanWebsite()
    }

    fun scanFirebaseRules() {
        val text = firebaseRulesInput.value.trim()
        if (text.isEmpty()) {
            _statusMessage.value = "Paste Firestore, RTDB JSON, or Storage rules first."
            return
        }
        viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = "Auditing Firebase security rules…"
            try {
                val output = withContext(Dispatchers.Default) {
                    container.firebaseRulesAnalyzer.analyzeRules(
                        rulesText = text,
                        fileName = firebaseFileName.value.trim().ifBlank { "firestore.rules" },
                    )
                }
                persistAndOpen(output)
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
            }
        }
    }

    fun enrichFindingWithAi(finding: VulnerabilityFindingEntity, languageCode: String) {
        viewModelScope.launch {
            _enrichingFindingId.value = finding.id
            try {
                val prefs = container.securityRepository.getPreferences()
                when (
                    val res = container.llmAdvisor.explainFinding(
                        endpointUrl = prefs.llmEndpointUrl,
                        modelName = prefs.llmModelName,
                        apiKey = _sessionLlmApiKey.value,
                        finding = finding,
                        languageCode = languageCode,
                    )
                ) {
                    is PluggableLlmAdvisor.AdvisorResult.Success -> {
                        auditDao.updateFindingAiNote(finding.id, res.explanation)
                        auditDao.markScanAiEnriched(finding.scanId)
                        _selectedFindings.value = auditDao.getFindingsForScan(finding.scanId)
                        _selectedScan.value = auditDao.getScanById(finding.scanId)
                        _statusMessage.value = "AI explanation attached."
                    }
                    is PluggableLlmAdvisor.AdvisorResult.NotConfigured -> _statusMessage.value = res.reason
                    is PluggableLlmAdvisor.AdvisorResult.Failure -> _statusMessage.value = res.reason
                }
            } finally {
                _enrichingFindingId.value = null
            }
        }
    }

    fun exportReport(context: Context, uri: Uri, format: String) {
        val scan = _selectedScan.value ?: return
        val findings = _selectedFindings.value
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    when (format.uppercase()) {
                        "JSON" -> context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                            it.write(ReportExporter.toJsonReport(scan, findings))
                        } ?: error("Could not open JSON output stream.")
                        "HTML" -> context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                            it.write(ReportExporter.toHtmlReport(scan, findings))
                        } ?: error("Could not open HTML output stream.")
                        "PDF" -> ReportExporter.writePdfReport(context, uri, scan, findings)
                    }
                }
            }.onSuccess {
                _statusMessage.value = "$format report exported successfully."
            }.onFailure { err ->
                _statusMessage.value = "Export failed: ${err.message}"
            }
        }
    }

    private suspend fun persistScanOnly(output: AuditAnalysisOutput): ScanSessionEntity {
        val previous = auditDao.getLatestScanForTarget(output.scanType.name, output.targetName)
        val prevFindings = previous?.let { auditDao.getFindingsForScan(it.id) }.orEmpty()
        val session = AuditScoring.buildSessionEntity(
            output = output,
            previousFindings = prevFindings,
            previousScanId = previous?.id,
        )
        val scanId = auditDao.insertScan(session)
        val findingEntities = output.findings.map { it.toEntity(scanId) }
        auditDao.insertFindings(findingEntities)

        val savedScan = auditDao.getScanById(scanId) ?: session.copy(id = scanId)
        _statusMessage.value = "${AuditScanType.fromString(savedScan.scanType).labelEn} scan complete · Score ${savedScan.securityScore}/100."
        return savedScan
    }

    private suspend fun persistAndOpen(output: AuditAnalysisOutput) {
        val savedScan = persistScanOnly(output)
        _selectedScan.value = savedScan
        _selectedFindings.value = auditDao.getFindingsForScan(savedScan.id)
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()
    }

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return AuditViewModel(container) as T
        }
    }
}
