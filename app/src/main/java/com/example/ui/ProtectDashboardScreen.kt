package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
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
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import com.example.R
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityMetricsEntity
import com.example.security.DomainThreatEngine
import com.example.security.SpywareDetector
import com.example.security.UrlPhishingScanner
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

@Composable
fun ProtectDashboardScreen(
    metrics: SecurityMetricsEntity,
    spyAudit: SpywareDetector.AuditReport?,
    alerts: List<SecurityAlertEntity>,
    urlInput: String,
    urlResult: UrlPhishingScanner.ScanResult?,
    smsPermissionGranted: Boolean,
    onUrlInputChange: (String) -> Unit,
    onScanUrlClick: (String?) -> Unit,
    onGoToSms: () -> Unit,
    onGoToSpyCheck: () -> Unit,
    onGoToAppScan: () -> Unit,
    onUninstallPackage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors
    val hasHighRisk = spyAudit?.overallRisk == SpywareDetector.RiskLevel.HIGH_RISK ||
        alerts.any { it.threatClass == "MALICIOUS" && !it.resolved }
    val statusColor = when {
        hasHighRisk -> sec.malicious
        spyAudit?.overallRisk == SpywareDetector.RiskLevel.ATTENTION -> sec.suspicious
        else -> sec.safe
    }
    val statusTitle = when {
        hasHighRisk -> "Action Recommended"
        spyAudit?.overallRisk == SpywareDetector.RiskLevel.ATTENTION -> "Review Settings"
        else -> "Protected (No VPN)"
    }

    val previewPainter = if (LocalInspectionMode.current) {
        painterResource(R.drawable.img_vpn_shield_hero)
    } else {
        null
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero card
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, statusColor.copy(alpha = 0.45f)),
            ) {
                Column {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(16f / 7.5f)
                            .clip(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)),
                    ) {
                        AsyncImage(
                            model = R.drawable.img_vpn_shield_hero,
                            contentDescription = stringResource(R.string.cd_security_hero),
                            placeholder = previewPainter,
                            error = previewPainter,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize(),
                        )
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .background(
                                    Brush.verticalGradient(
                                        listOf(
                                            Color(0xFF080E16).copy(alpha = 0.2f),
                                            Color(0xFF080E16).copy(alpha = 0.9f),
                                        ),
                                    ),
                                ),
                        )
                        Surface(
                            modifier = Modifier
                                .align(Alignment.TopStart)
                                .padding(14.dp),
                            shape = RoundedCornerShape(20.dp),
                            color = Color(0xFF080E16).copy(alpha = 0.8f),
                            border = BorderStroke(1.dp, sec.safe.copy(alpha = 0.6f)),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Box(modifier = Modifier.size(8.dp).background(sec.safe, CircleShape))
                                Text(
                                    text = stringResource(R.string.no_vpn_badge),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = sec.safe,
                                )
                            }
                        }
                        Column(
                            modifier = Modifier
                                .align(Alignment.BottomStart)
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                        ) {
                            Text(
                                text = statusTitle,
                                style = MaterialTheme.typography.headlineMedium,
                                color = Color.White,
                            )
                            Text(
                                text = "On-device SMS, Spyware & App Install Guard — zero URL interference",
                                style = MaterialTheme.typography.bodySmall,
                                color = Color.White.copy(alpha = 0.84f),
                            )
                        }
                    }

                    // Quick Action Buttons
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = onGoToAppScan,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("quick_app_scan_button"),
                        ) {
                            Icon(Icons.Rounded.Apps, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("App Scan")
                        }
                        OutlinedButton(
                            onClick = onGoToSpyCheck,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("quick_spy_check_button"),
                        ) {
                            Icon(Icons.Rounded.Visibility, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Spy Check")
                        }
                    }
                }
            }
        }

        // Real Telemetry Grid
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricCard(
                        title = "SMS Guard",
                        value = metrics.smsScannedCount.toString(),
                        subtitle = if (smsPermissionGranted) {
                            "${metrics.smsThreatsCount} phishing flagged"
                        } else {
                            "Permission needed"
                        },
                        icon = Icons.Rounded.MarkEmailUnread,
                        accentColor = if (smsPermissionGranted) sec.safe else sec.suspicious,
                        modifier = Modifier
                            .weight(1f)
                            .clickable(onClick = onGoToSms),
                    )
                    MetricCard(
                        title = "Apps Scanned",
                        value = metrics.appsScannedCount.toString(),
                        subtitle = "${metrics.appsFlaggedCount} risky flagged",
                        icon = Icons.Rounded.Apps,
                        accentColor = if (metrics.appsFlaggedCount > 0) sec.malicious else sec.unknown,
                        modifier = Modifier
                            .weight(1f)
                            .clickable(onClick = onGoToAppScan),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricCard(
                        title = "Nojordari Check",
                        value = when (spyAudit?.overallRisk) {
                            SpywareDetector.RiskLevel.HIGH_RISK -> "RISK"
                            SpywareDetector.RiskLevel.ATTENTION -> "WARN"
                            SpywareDetector.RiskLevel.CLEAR -> "CLEAR"
                            null -> "—"
                        },
                        subtitle = "${spyAudit?.findings?.size ?: 0} indicator(s)",
                        icon = Icons.Rounded.Visibility,
                        accentColor = statusColor,
                        modifier = Modifier
                            .weight(1f)
                            .clickable(onClick = onGoToSpyCheck),
                    )
                    MetricCard(
                        title = "URLs Checked",
                        value = metrics.urlsScannedCount.toString(),
                        subtitle = "DB v${metrics.threatDbVersion}",
                        icon = Icons.Rounded.Link,
                        accentColor = sec.unknown,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Instant URL Checker Card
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
                        text = "Instant Phishing URL Checker",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = onUrlInputChange,
                        placeholder = { Text("Paste link (e.g., bkash-kyc-verify.safeguard.invalid)") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("url_input_field"),
                        shape = RoundedCornerShape(14.dp),
                    )
                    Button(
                        onClick = { onScanUrlClick(null) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("scan_url_button"),
                    ) {
                        Icon(Icons.Rounded.Search, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.action_scan_url))
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        listOf(
                            "bkash-kyc-verify.safeguard.invalid",
                            "malware-test.safeguard.invalid",
                            "example.com",
                        ).forEach { sample ->
                            AssistChip(
                                onClick = { onScanUrlClick(sample) },
                                label = { Text(sample, style = MaterialTheme.typography.labelSmall) },
                                modifier = Modifier.heightIn(min = 48.dp),
                            )
                        }
                    }

                    if (urlResult != null) {
                        val accent = when (urlResult.threatClass) {
                            DomainThreatEngine.ThreatClass.MALICIOUS -> sec.malicious
                            DomainThreatEngine.ThreatClass.SUSPICIOUS -> sec.suspicious
                            DomainThreatEngine.ThreatClass.SAFE -> sec.safe
                            DomainThreatEngine.ThreatClass.UNKNOWN -> sec.unknown
                        }
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            border = BorderStroke(1.dp, accent.copy(alpha = 0.5f)),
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
                                    ThreatClassBadge(urlResult.threatClass)
                                    Text(
                                        text = "${urlResult.riskScore}/100",
                                        style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = accent,
                                    )
                                }
                                LinearProgressIndicator(
                                    progress = { (urlResult.riskScore / 100f).coerceIn(0f, 1f) },
                                    color = accent,
                                    trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(6.dp)
                                        .clip(RoundedCornerShape(4.dp)),
                                )
                                Text(
                                    text = urlResult.summary,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }
                    }
                }
            }
        }

        // Recent Alerts
        if (alerts.isNotEmpty()) {
            item {
                Text(
                    text = "Recent Security Alerts",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            items(alerts.take(5), key = { it.id }) { alert ->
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
                        verticalArrangement = Arrangement.spacedBy(6.dp),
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
                            text = alert.title,
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = alert.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (alert.targetPackage != null && !alert.resolved) {
                            OutlinedButton(
                                onClick = { onUninstallPackage(alert.targetPackage) },
                                modifier = Modifier.heightIn(min = 48.dp),
                            ) {
                                Text(stringResource(R.string.action_uninstall))
                            }
                        }
                    }
                }
            }
        } else {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.CheckCircle, null, tint = sec.safe)
                        Text(
                            text = "No phishing SMS or dangerous apps detected yet. Your device stays clean without any VPN redirect.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}
