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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.PlaylistAddCheck
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.SecurityAlertEntity
import com.example.data.local.SecurityPreferencesEntity
import com.example.data.local.ThreatDomainEntity
import com.example.data.local.UserDomainRuleEntity
import com.example.security.DomainThreatEngine
import com.example.security.SecurityRepository
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

private enum class RulesTab(val label: String) {
    CUSTOM("My Rules"),
    THREAT_DB("Threat DB"),
    ALERTS("Alerts"),
}

@Composable
fun DomainRulesScreen(
    userRules: List<UserDomainRuleEntity>,
    threatDomains: List<ThreatDomainEntity>,
    alerts: List<SecurityAlertEntity>,
    preferences: SecurityPreferencesEntity,
    onAddRule: (domain: String, ruleType: String, note: String) -> Unit,
    onDeleteRule: (domain: String) -> Unit,
    onRetentionChange: (Int) -> Unit,
    onClearAlerts: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors
    var domainInput by remember { mutableStateOf("") }
    var selectedType by remember { mutableStateOf(SecurityRepository.RULE_BLACKLIST) }
    var activeTab by remember { mutableStateOf(RulesTab.CUSTOM) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = sec.unknownContainer.copy(alpha = 0.5f),
                border = BorderStroke(1.dp, sec.unknown.copy(alpha = 0.35f)),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Rounded.Shield, null, tint = sec.unknown, modifier = Modifier.size(20.dp))
                    Text(
                        text = "Precedence: Confirmed Threat DB (always flagged; cannot be bypassed by allowlist) → User Blacklist → User Whitelist → Heuristics → Unknown.",
                        style = MaterialTheme.typography.bodySmall,
                        color = sec.onUnknownContainer,
                    )
                }
            }
        }

        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RulesTab.entries.forEach { tab ->
                    val count = when (tab) {
                        RulesTab.CUSTOM -> userRules.size
                        RulesTab.THREAT_DB -> threatDomains.size
                        RulesTab.ALERTS -> alerts.size
                    }
                    FilterChip(
                        selected = activeTab == tab,
                        onClick = { activeTab = tab },
                        label = { Text("${tab.label} ($count)") },
                        modifier = Modifier.heightIn(min = 48.dp),
                    )
                }
            }
        }

        when (activeTab) {
            RulesTab.CUSTOM -> {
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
                            OutlinedTextField(
                                value = domainInput,
                                onValueChange = { domainInput = it },
                                placeholder = { Text("domain.example.com") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("add_rule_input"),
                                shape = RoundedCornerShape(14.dp),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = selectedType == SecurityRepository.RULE_BLACKLIST,
                                    onClick = { selectedType = SecurityRepository.RULE_BLACKLIST },
                                    label = { Text("Blacklist") },
                                    leadingIcon = { Icon(Icons.Rounded.Block, null, modifier = Modifier.size(16.dp)) },
                                    modifier = Modifier.heightIn(min = 48.dp),
                                )
                                FilterChip(
                                    selected = selectedType == SecurityRepository.RULE_WHITELIST,
                                    onClick = { selectedType = SecurityRepository.RULE_WHITELIST },
                                    label = { Text("Whitelist") },
                                    leadingIcon = { Icon(Icons.Rounded.PlaylistAddCheck, null, modifier = Modifier.size(16.dp)) },
                                    modifier = Modifier.heightIn(min = 48.dp),
                                )
                            }
                            Button(
                                onClick = {
                                    if (domainInput.isNotBlank()) {
                                        onAddRule(domainInput, selectedType, "Custom rule")
                                        domainInput = ""
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("add_rule_submit"),
                            ) {
                                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(stringResource(R.string.action_add_rule))
                            }
                        }
                    }
                }
                if (userRules.isEmpty()) {
                    item {
                        Text(
                            text = "No custom blacklist or whitelist rules yet.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                } else {
                    items(userRules, key = { it.domain }) { rule ->
                        val isBlock = rule.ruleType == SecurityRepository.RULE_BLACKLIST
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.surfaceContainer,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 14.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = if (isBlock) Icons.Rounded.Block else Icons.Rounded.PlaylistAddCheck,
                                    contentDescription = null,
                                    tint = if (isBlock) sec.malicious else sec.safe,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = rule.domain,
                                        style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    Text(
                                        text = "${rule.ruleType} · ${formatTimestamp(rule.createdAtMs)}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                IconButton(onClick = { onDeleteRule(rule.domain) }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = stringResource(R.string.action_delete))
                                }
                            }
                        }
                    }
                }
            }

            RulesTab.THREAT_DB -> {
                items(threatDomains, key = { it.domain }) { item ->
                    val tc = when (item.category) {
                        SecurityRepository.CATEGORY_MALICIOUS,
                        SecurityRepository.CATEGORY_PHISHING -> DomainThreatEngine.ThreatClass.MALICIOUS
                        SecurityRepository.CATEGORY_SUSPICIOUS -> DomainThreatEngine.ThreatClass.SUSPICIOUS
                        else -> DomainThreatEngine.ThreatClass.SAFE
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = item.domain,
                                    style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    modifier = Modifier.weight(1f),
                                )
                                Spacer(Modifier.width(8.dp))
                                ThreatClassBadge(tc)
                            }
                            Text(
                                text = "${item.category} · ${item.note}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            RulesTab.ALERTS -> {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(7, 30, 90).forEach { days ->
                                FilterChip(
                                    selected = preferences.historyRetentionDays == days,
                                    onClick = { onRetentionChange(days) },
                                    label = { Text("${days}d") },
                                    modifier = Modifier.heightIn(min = 48.dp),
                                )
                            }
                        }
                        if (alerts.isNotEmpty()) {
                            OutlinedButton(
                                onClick = onClearAlerts,
                                modifier = Modifier.heightIn(min = 48.dp),
                            ) {
                                Icon(Icons.Rounded.DeleteSweep, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Clear")
                            }
                        }
                    }
                }
                if (alerts.isEmpty()) {
                    item {
                        Text(
                            text = "No security alerts recorded yet.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                } else {
                    items(alerts, key = { it.id }) { alert ->
                        val tc = runCatching {
                            DomainThreatEngine.ThreatClass.valueOf(alert.threatClass)
                        }.getOrDefault(DomainThreatEngine.ThreatClass.SUSPICIOUS)
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.surfaceContainer,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    ThreatClassBadge(tc)
                                    Text(
                                        text = "${alert.alertType} · ${formatTimestamp(alert.timestampMs)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Text(alert.title, style = MaterialTheme.typography.titleSmall)
                                Text(alert.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}
