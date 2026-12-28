package com.example.ui

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.security.SpywareDetector
import com.example.ui.theme.SafeGuardTheme

@Composable
fun SpyCheckScreen(
    audit: SpywareDetector.AuditReport?,
    isAuditing: Boolean,
    onRunAudit: () -> Unit,
    onOpenSettingsForFinding: (SpywareDetector.SurveillanceFinding) -> Unit,
    onUninstallPackage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors
    val overallColor = when (audit?.overallRisk) {
        SpywareDetector.RiskLevel.HIGH_RISK -> sec.malicious
        SpywareDetector.RiskLevel.ATTENTION -> sec.suspicious
        SpywareDetector.RiskLevel.CLEAR -> sec.safe
        null -> sec.unknown
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, overallColor.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Visibility, null, tint = overallColor, modifier = Modifier.size(28.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Phone Surveillance Check",
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = "নজরদারি চেক — real Android OS audit",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Text(
                        text = "Inspects Device Admins, Accessibility screen-readers, Notification OTP listeners, USB Debugging (ADB), and apps with spyware permission combinations.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(
                        onClick = onRunAudit,
                        enabled = !isAuditing,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("run_spy_audit_button"),
                    ) {
                        if (isAuditing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        } else {
                            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.action_run_spy_check))
                    }
                }
            }
        }

        if (audit != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        MetricCard(
                            title = "Device Admins",
                            value = audit.deviceAdminCount.toString(),
                            subtitle = "3rd-party admins",
                            icon = Icons.Rounded.AdminPanelSettings,
                            accentColor = if (audit.deviceAdminCount > 0) sec.malicious else sec.safe,
                            modifier = Modifier.weight(1f),
                        )
                        MetricCard(
                            title = "Screen Readers",
                            value = audit.accessibilityCount.toString(),
                            subtitle = "Accessibility apps",
                            icon = Icons.Rounded.Visibility,
                            accentColor = if (audit.accessibilityCount > 0) sec.malicious else sec.safe,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        MetricCard(
                            title = "Notif Readers",
                            value = audit.notificationListenerCount.toString(),
                            subtitle = "Can read OTP alerts",
                            icon = Icons.Rounded.NotificationsActive,
                            accentColor = if (audit.notificationListenerCount > 0) sec.suspicious else sec.safe,
                            modifier = Modifier.weight(1f),
                        )
                        MetricCard(
                            title = "USB Debug (ADB)",
                            value = if (audit.adbEnabled) "ON" else "OFF",
                            subtitle = if (audit.adbEnabled) "Review setting" else "Secure",
                            icon = Icons.Rounded.Usb,
                            accentColor = if (audit.adbEnabled) sec.suspicious else sec.safe,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            if (audit.findings.isEmpty()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                        color = sec.safeContainer.copy(alpha = 0.45f),
                        border = BorderStroke(1.dp, sec.safe.copy(alpha = 0.4f)),
                    ) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Rounded.CheckCircle, null, tint = sec.safe, modifier = Modifier.size(24.dp))
                            Column {
                                Text(
                                    text = "No Active Surveillance Signals Found",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = sec.onSafeContainer,
                                )
                                Text(
                                    text = "Checked ${formatTimestamp(audit.checkedAtMs)}. No untrusted Device Admins, Accessibility readers, or spy permission clusters detected.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = sec.onSafeContainer.copy(alpha = 0.85f),
                                )
                            }
                        }
                    }
                }
            } else {
                items(audit.findings, key = { it.id }) { finding ->
                    val tint = if (finding.riskLevel == SpywareDetector.RiskLevel.HIGH_RISK) sec.malicious else sec.suspicious
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        border = BorderStroke(1.dp, tint.copy(alpha = 0.45f)),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = finding.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = finding.detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = { onOpenSettingsForFinding(finding) },
                                    modifier = Modifier.heightIn(min = 48.dp),
                                ) {
                                    Icon(Icons.Rounded.Settings, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Open Settings")
                                }
                                if (finding.packageName != null) {
                                    OutlinedButton(
                                        onClick = { onUninstallPackage(finding.packageName) },
                                        modifier = Modifier.heightIn(min = 48.dp),
                                    ) {
                                        Text(stringResource(R.string.action_uninstall))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
