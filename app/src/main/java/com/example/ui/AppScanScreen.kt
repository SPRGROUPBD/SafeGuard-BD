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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import com.example.data.local.SecurityPreferencesEntity
import com.example.security.DomainThreatEngine
import com.example.security.InstalledAppScanner
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

private enum class AppFilter(val label: String) {
    ALL("All"),
    FLAGGED("Flagged"),
    SIDELOADED("Sideloaded"),
}

@Composable
fun AppScanScreen(
    reports: List<InstalledAppScanner.AppScanReport>,
    isScanning: Boolean,
    preferences: SecurityPreferencesEntity,
    onScanApps: () -> Unit,
    onToggleAutoScan: (Boolean) -> Unit,
    onToggleAutoUninstallPrompt: (Boolean) -> Unit,
    onUninstallPackage: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onAuditManifest: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val sec = SafeGuardTheme.securityColors
    var selectedFilter by remember { mutableStateOf(AppFilter.ALL) }

    val filtered = remember(reports, selectedFilter) {
        when (selectedFilter) {
            AppFilter.ALL -> reports
            AppFilter.FLAGGED -> reports.filter { it.shouldRecommendUninstall }
            AppFilter.SIDELOADED -> reports.filter { it.isSideloaded }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Apps, null, tint = sec.safe, modifier = Modifier.size(26.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Installed App Threat Scanner",
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = "Auto-scans every newly installed or updated APK",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Auto-Scan New Installs", style = MaterialTheme.typography.titleSmall)
                            Text("Runs automatically on app install/update", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(
                            checked = preferences.appAutoScanEnabled,
                            onCheckedChange = onToggleAutoScan,
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Auto-Open Uninstall Prompt", style = MaterialTheme.typography.titleSmall)
                            Text("Prompts removal when phishing/risky app detected", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(
                            checked = preferences.autoOpenUninstallPrompt,
                            onCheckedChange = onToggleAutoUninstallPrompt,
                        )
                    }

                    InfoNoticeBanner(message = stringResource(R.string.uninstall_os_note))

                    Button(
                        onClick = onScanApps,
                        enabled = !isScanning,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("scan_installed_apps_button"),
                    ) {
                        if (isScanning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        } else {
                            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.action_scan_apps))
                    }
                }
            }
        }

        if (reports.isNotEmpty()) {
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppFilter.entries.forEach { filter ->
                        val count = when (filter) {
                            AppFilter.ALL -> reports.size
                            AppFilter.FLAGGED -> reports.count { it.shouldRecommendUninstall }
                            AppFilter.SIDELOADED -> reports.count { it.isSideloaded }
                        }
                        FilterChip(
                            selected = selectedFilter == filter,
                            onClick = { selectedFilter = filter },
                            label = { Text("${filter.label} ($count)") },
                            modifier = Modifier.heightIn(min = 48.dp),
                        )
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Text(
                        text = if (reports.isEmpty()) {
                            "Tap 'Scan Installed Apps' to audit all non-system apps for phishing URLs, fake banking brands, and spyware permissions."
                        } else {
                            "No apps match the selected filter."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(18.dp),
                    )
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val accent = when (app.threatClass) {
                    DomainThreatEngine.ThreatClass.MALICIOUS -> sec.malicious
                    DomainThreatEngine.ThreatClass.SUSPICIOUS -> sec.suspicious
                    else -> MaterialTheme.colorScheme.outlineVariant
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, accent),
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
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.appLabel,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = "${app.packageName} · v${app.versionName}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            ThreatClassBadge(app.threatClass)
                        }

                        Text(
                            text = if (app.isSideloaded) {
                                "Source: Sideloaded (${app.installerDisplayName}) · SDK ${app.targetSdk} · ${app.exportedComponentCount} exported"
                            } else {
                                "Source: ${app.installerDisplayName} · SDK ${app.targetSdk} · ${app.exportedComponentCount} exported"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (app.isSideloaded) sec.suspicious else MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        app.findings.forEach { finding ->
                            Text(
                                text = "• ${finding.title}: ${finding.detail}",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (finding.critical) sec.malicious else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (app.shouldRecommendUninstall) {
                                Button(
                                    onClick = { onUninstallPackage(app.packageName) },
                                    colors = ButtonDefaults.buttonColors(containerColor = sec.malicious),
                                    modifier = Modifier.heightIn(min = 48.dp),
                                ) {
                                    Icon(Icons.Rounded.DeleteForever, null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(stringResource(R.string.action_uninstall))
                                }
                            }
                            OutlinedButton(
                                onClick = { onAuditManifest(app.packageName) },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("apps_audit_manifest_${app.packageName}"),
                            ) {
                                Icon(Icons.Rounded.Security, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Audit APK")
                            }
                            OutlinedButton(
                                onClick = { onOpenAppInfo(app.packageName) },
                                modifier = Modifier.heightIn(min = 48.dp),
                            ) {
                                Icon(Icons.Rounded.Info, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(stringResource(R.string.action_app_info))
                            }
                        }
                    }
                }
            }
        }
    }
}
