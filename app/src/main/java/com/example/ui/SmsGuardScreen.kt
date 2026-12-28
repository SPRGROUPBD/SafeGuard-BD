package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityPreferencesEntity
import com.example.security.DomainThreatEngine
import com.example.security.SecurityRepository
import com.example.security.SmsInboxScanner
import com.example.security.SmsPhishingAnalyzer
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

@Composable
fun SmsGuardScreen(
    smsPermissionGranted: Boolean,
    preferences: SecurityPreferencesEntity,
    isScanningInbox: Boolean,
    inboxSummary: SmsInboxScanner.InboxScanSummary?,
    smsAlerts: List<SecurityAlertEntity>,
    testSender: String,
    testBody: String,
    testResult: SmsPhishingAnalyzer.SmsScanResult?,
    onRequestSmsPermission: () -> Unit,
    onScanInboxClick: () -> Unit,
    onToggleAutoScan: (Boolean) -> Unit,
    onTestSenderChange: (String) -> Unit,
    onTestBodyChange: (String) -> Unit,
    onAnalyzeSampleSms: (String?) -> Unit,
    onAddSenderRule: (sender: String, ruleType: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Real-time SMS Auto-Read card
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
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
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "SMS Auto-Read Phishing Guard",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = stringResource(R.string.sms_privacy_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = preferences.smsAutoScanEnabled,
                            onCheckedChange = onToggleAutoScan,
                            modifier = Modifier.testTag("sms_auto_scan_switch"),
                        )
                    }

                    if (!smsPermissionGranted) {
                        InfoNoticeBanner(
                            message = "Grant SMS permission so SafeGuard BD can automatically inspect incoming SMS links and scan your inbox on-device.",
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

        // Manual / Test SMS Analyzer (Bangla + Banglish + English)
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

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        AssistChip(
                            onClick = {
                                onAnalyzeSampleSms("আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই যাচাই করুন: http://bkash-kyc-verify.safeguard.invalid/otp")
                            },
                            label = { Text("Test বাংলা bKash Scam") },
                            modifier = Modifier.heightIn(min = 48.dp),
                        )
                        AssistChip(
                            onClick = {
                                onAnalyzeSampleSms("Urgent: verify your Nagad PIN to claim 5000tk bonus at http://nagad-otp-claim.safeguard.invalid")
                            },
                            label = { Text("Test Nagad OTP Lure") },
                            modifier = Modifier.heightIn(min = 48.dp),
                        )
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

        // Flagged SMS History
        if (smsAlerts.isNotEmpty()) {
            item {
                Text(
                    text = "Flagged SMS Alerts (${smsAlerts.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            items(smsAlerts.filter { it.alertType == SecurityRepository.ALERT_SMS_PHISHING }, key = { it.id }) { alert ->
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
