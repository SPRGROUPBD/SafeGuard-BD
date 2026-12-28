package com.example.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityMetricsEntity
import com.example.data.local.SecurityPreferencesEntity
import com.example.security.DomainThreatEngine
import com.example.security.SecurityRepository
import com.example.security.SmsInboxScanner
import com.example.security.SmsMonitorEvent
import com.example.security.SmsPhishingAnalyzer
import com.example.security.SmsSimulationScenario
import com.example.security.SmsSimulationScenarios
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

@Composable
fun SmsGuardScreen(
    smsPermissionGranted: Boolean,
    metrics: SecurityMetricsEntity,
    preferences: SecurityPreferencesEntity,
    isScanningInbox: Boolean,
    inboxSummary: SmsInboxScanner.InboxScanSummary?,
    liveEvents: List<SmsMonitorEvent>,
    isAutoSimulating: Boolean,
    simulationStepLabel: String?,
    smsAlerts: List<SecurityAlertEntity>,
    testSender: String,
    testBody: String,
    testResult: SmsPhishingAnalyzer.SmsScanResult?,
    onRequestSmsPermission: () -> Unit,
    onScanInboxClick: () -> Unit,
    onToggleAutoScan: (Boolean) -> Unit,
    onSimulateScenario: (SmsSimulationScenario) -> Unit,
    onToggleAutoSimulation: () -> Unit,
    onClearLiveFeed: () -> Unit,
    onTestSenderChange: (String) -> Unit,
    onTestBodyChange: (String) -> Unit,
    onAnalyzeSampleSms: (String?) -> Unit,
    onAddSenderRule: (sender: String, ruleType: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors
    val isLiveActive = smsPermissionGranted && preferences.smsAutoScanEnabled
    val isMonitoring = isLiveActive || isAutoSimulating
    val statusColor by animateColorAsState(
        targetValue = when {
            isAutoSimulating -> sec.suspicious
            isLiveActive -> sec.safe
            !smsPermissionGranted -> sec.malicious
            else -> sec.unknown
        },
        label = "monitor_status_color",
    )
    val pulseTransition = rememberInfiniteTransition(label = "radar_pulse")
    val pulseAlpha by pulseTransition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "radar_pulse_alpha",
    )

    val linksCaughtCount = liveEvents.sumOf { it.result.flaggedUrls.size }
    val filteredSmsAlerts = smsAlerts.filter { it.alertType == SecurityRepository.ALERT_SMS_PHISHING }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("sms_monitor_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // 1. Live SMS Phishing Monitor Hero Card
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, statusColor.copy(alpha = 0.45f)),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(
                            Brush.linearGradient(
                                colors = listOf(
                                    statusColor.copy(alpha = 0.14f),
                                    MaterialTheme.colorScheme.surfaceContainer,
                                ),
                            ),
                        ),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(40.dp)
                                        .clip(CircleShape)
                                        .background(statusColor.copy(alpha = 0.18f)),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Radar,
                                        contentDescription = "SMS live monitor status",
                                        tint = statusColor,
                                        modifier = Modifier
                                            .size(22.dp)
                                            .alpha(if (isMonitoring) pulseAlpha else 1f),
                                    )
                                }
                                Column {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(8.dp)
                                                .clip(CircleShape)
                                                .background(statusColor)
                                                .alpha(if (isMonitoring) pulseAlpha else 1f),
                                        )
                                        Text(
                                            text = when {
                                                isAutoSimulating -> "SIMULATION ACTIVE"
                                                isLiveActive -> "LIVE MONITOR ACTIVE"
                                                !smsPermissionGranted -> "PERMISSION NEEDED"
                                                else -> "MONITOR PAUSED"
                                            },
                                            style = MaterialTheme.typography.labelMedium.copy(
                                                fontFamily = JetBrainsMonoFontFamily,
                                            ),
                                            fontWeight = FontWeight.Bold,
                                            color = statusColor,
                                        )
                                    }
                                    Text(
                                        text = "SMS Phishing Monitor",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                            }
                            Switch(
                                checked = preferences.smsAutoScanEnabled,
                                onCheckedChange = onToggleAutoScan,
                                modifier = Modifier.testTag("sms_auto_scan_switch"),
                            )
                        }

                        // Compact telemetry row
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            MonitorStatPill(
                                label = "Checked",
                                value = metrics.smsScannedCount.toString(),
                                accent = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.weight(1f),
                            )
                            MonitorStatPill(
                                label = "Threats",
                                value = metrics.smsThreatsCount.toString(),
                                accent = sec.malicious,
                                modifier = Modifier.weight(1f),
                            )
                            MonitorStatPill(
                                label = "Bad Links",
                                value = linksCaughtCount.toString(),
                                accent = sec.suspicious,
                                modifier = Modifier.weight(1f),
                            )
                        }

                        Text(
                            text = stringResource(R.string.sms_privacy_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        if (!smsPermissionGranted) {
                            InfoNoticeBanner(
                                message = "Grant SMS permission for live carrier SMS monitoring, or use Automated Simulation below right now.",
                                isWarning = true,
                            )
                            Button(
                                onClick = onRequestSmsPermission,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("grant_sms_permission_button"),
                            ) {
                                Icon(Icons.Rounded.Security, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(stringResource(R.string.action_grant_permission))
                            }
                        } else {
                            Button(
                                onClick = onScanInboxClick,
                                enabled = !isScanningInbox,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("scan_sms_inbox_button"),
                            ) {
                                if (isScanningInbox) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp,
                                        color = MaterialTheme.colorScheme.onPrimary,
                                    )
                                } else {
                                    Icon(Icons.Rounded.MarkEmailUnread, null, modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(8.dp))
                                Text(stringResource(R.string.action_scan_inbox))
                            }
                        }

                        if (inboxSummary != null && inboxSummary.permissionGranted) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                            ) {
                                Text(
                                    text = "Last inbox scan: ${inboxSummary.totalScanned} SMS checked · ${inboxSummary.flaggedMessages.size} threat(s) flagged.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                        }
                    }
                }
            }
        }

        // 2. Automated Receiver Simulation Card
        item {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("sms_simulation_card"),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(
                    1.dp,
                    if (isAutoSimulating) sec.suspicious.copy(alpha = 0.7f) else MaterialTheme.colorScheme.outlineVariant,
                ),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Automated Receiver Simulation",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = "Dispatches safe test SMS payloads through the real phishing analyzer & triggers instant warning banners.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = sec.suspiciousContainer,
                            border = BorderStroke(1.dp, sec.suspicious.copy(alpha = 0.4f)),
                        ) {
                            Text(
                                text = "SIM",
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontFamily = JetBrainsMonoFontFamily,
                                ),
                                fontWeight = FontWeight.Bold,
                                color = sec.onSuspiciousContainer,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            )
                        }
                    }

                    if (isAutoSimulating) {
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth(),
                            color = sec.suspicious,
                        )
                        simulationStepLabel?.let { step ->
                            Text(
                                text = step,
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontFamily = JetBrainsMonoFontFamily,
                                ),
                                color = sec.suspicious,
                            )
                        }
                    }

                    Button(
                        onClick = onToggleAutoSimulation,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isAutoSimulating) sec.malicious else MaterialTheme.colorScheme.primary,
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("toggle_auto_simulation_button"),
                    ) {
                        Icon(
                            imageVector = if (isAutoSimulating) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(if (isAutoSimulating) "Stop Auto Simulation" else "Start Auto Simulation")
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        SmsSimulationScenarios.all.forEach { scenario ->
                            AssistChip(
                                onClick = { onSimulateScenario(scenario) },
                                label = { Text(scenario.title) },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("sim_chip_${scenario.id}"),
                            )
                        }
                    }
                }
            }
        }

        // 3. Live Monitoring Feed
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Live Incoming Stream (${liveEvents.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (liveEvents.isNotEmpty()) {
                    TextButton(
                        onClick = onClearLiveFeed,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("clear_live_feed_button"),
                    ) {
                        Icon(Icons.Rounded.DeleteSweep, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Clear")
                    }
                }
            }
        }

        if (liveEvents.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.MarkEmailUnread,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(28.dp),
                        )
                        Text(
                            text = "No incoming SMS events yet",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "Tap Start Auto Simulation or wait for a real SMS to watch instant threat scoring and warning banners.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(liveEvents, key = { it.id }) { event ->
                LiveSmsEventCard(
                    event = event,
                    onBlockSender = { onAddSenderRule(event.sender, SecurityRepository.RULE_BLACKLIST) },
                )
            }
        }

        // 4. Manual / Test SMS Analyzer (Bangla + Banglish + English)
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Inspect SMS Text (English / বাংলা)",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    OutlinedTextField(
                        value = testSender,
                        onValueChange = onTestSenderChange,
                        label = { Text("Sender Number / ID") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                    )
                    OutlinedTextField(
                        value = testBody,
                        onValueChange = onTestBodyChange,
                        label = { Text("Paste suspicious SMS message") },
                        minLines = 3,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("sms_test_input"),
                        shape = RoundedCornerShape(14.dp),
                    )
                    OutlinedButton(
                        onClick = { onAnalyzeSampleSms(null) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("analyze_sms_button"),
                    ) {
                        Icon(Icons.Rounded.Sms, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Analyze SMS")
                    }

                    if (testResult != null) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            border = BorderStroke(
                                1.dp,
                                when (testResult.threatClass) {
                                    DomainThreatEngine.ThreatClass.MALICIOUS -> sec.malicious
                                    DomainThreatEngine.ThreatClass.SUSPICIOUS -> sec.suspicious
                                    else -> sec.safe
                                }.copy(alpha = 0.5f),
                            ),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    ThreatClassBadge(testResult.threatClass)
                                    Text(
                                        text = "Score ${testResult.riskScore}/100",
                                        style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                                if (testResult.extractedUrls.isNotEmpty()) {
                                    Text(
                                        text = "Links found: ${testResult.extractedUrls.joinToString(", ")}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = sec.malicious,
                                    )
                                }
                                testResult.reasons.forEach { reason ->
                                    Text(
                                        text = "• $reason",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = { onAddSenderRule(testResult.sender, SecurityRepository.RULE_BLACKLIST) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    ) {
                                        Text("Block Sender")
                                    }
                                    OutlinedButton(
                                        onClick = { onAddSenderRule(testResult.sender, SecurityRepository.RULE_WHITELIST) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    ) {
                                        Text("Trust Sender")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Flagged SMS History (persisted in Room)
        if (filteredSmsAlerts.isNotEmpty()) {
            item {
                Text(
                    text = "Saved Flagged SMS History (${filteredSmsAlerts.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            items(filteredSmsAlerts, key = { it.id }) { alert ->
                val threat = runCatching {
                    DomainThreatEngine.ThreatClass.valueOf(alert.threatClass)
                }.getOrDefault(DomainThreatEngine.ThreatClass.SUSPICIOUS)

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            ThreatClassBadge(threat)
                            Text(
                                text = formatTimestamp(alert.timestampMs),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            text = "From: ${alert.target}",
                            style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = alert.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MonitorStatPill(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                fontWeight = FontWeight.Bold,
                color = accent,
                maxLines = 1,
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
private fun LiveSmsEventCard(
    event: SmsMonitorEvent,
    onBlockSender: () -> Unit,
) {
    val sec = SafeGuardTheme.securityColors
    val borderColor = when (event.result.threatClass) {
        DomainThreatEngine.ThreatClass.MALICIOUS -> sec.malicious.copy(alpha = 0.55f)
        DomainThreatEngine.ThreatClass.SUSPICIOUS -> sec.suspicious.copy(alpha = 0.55f)
        else -> MaterialTheme.colorScheme.outlineVariant
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("live_sms_event_card_${event.id}"),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, borderColor),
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
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    ThreatClassBadge(event.result.threatClass)
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = if (event.isSimulated) sec.suspiciousContainer else sec.safeContainer,
                    ) {
                        Text(
                            text = if (event.isSimulated) "SIM" else "LIVE",
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                            ),
                            color = if (event.isSimulated) sec.onSuspiciousContainer else sec.onSafeContainer,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
                Text(
                    text = "${event.result.riskScore}/100 · ${formatTimestamp(event.timestampMs)}",
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontFamily = JetBrainsMonoFontFamily,
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Text(
                text = buildString {
                    append(event.sender)
                    if (!event.label.isNullOrBlank()) append(" · ${event.label}")
                },
                style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = event.bodyPreview,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (event.result.flaggedUrls.isNotEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.LinkOff,
                        contentDescription = "Detected link",
                        tint = sec.malicious,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = event.result.flaggedUrls.mapNotNull { it.normalizedDomain }
                            .ifEmpty { event.result.extractedUrls }
                            .joinToString(", "),
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = JetBrainsMonoFontFamily,
                        ),
                        color = sec.malicious,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            if (event.result.shouldAlert) {
                Spacer(Modifier.height(2.dp))
                OutlinedButton(
                    onClick = onBlockSender,
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Rounded.Block, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Block ${event.sender}", maxLines = 1)
                }
            }
        }
    }
}
