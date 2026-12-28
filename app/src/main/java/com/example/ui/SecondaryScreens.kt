package com.example.ui

import androidx.activity.compose.BackHandler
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
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.security.OemCompatibilityHelper
import com.example.ui.theme.SafeGuardTheme

private data class PrivacySection(
    val title: String,
    val body: String,
    val icon: ImageVector,
)

@Composable
fun SecurityPrivacyScreen(
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onBack)
    val context = LocalContext.current
    val sec = SafeGuardTheme.securityColors
    val oem = remember { OemCompatibilityHelper.inspectDevice(context) }

    val sections = listOf(
        PrivacySection(
            title = "No VPN & Zero URL Redirection",
            body = "SafeGuard BD does NOT use Android VpnService, never intercepts or redirects normal websites/URLs, and never installs root certificates.",
            icon = Icons.Rounded.Lock,
        ),
        PrivacySection(
            title = "SMS Filtering, Spam & Sender Rules",
            body = "RECEIVE_SMS and READ_SMS run 100% locally on-device to detect phishing links, OTP/PIN scams, and spam across English, Bengali, and Banglish. Supports custom Sender Blacklist & Whitelist. Benign SMS are never saved or uploaded.",
            icon = Icons.Rounded.MarkEmailUnread,
        ),
        PrivacySection(
            title = "Surveillance (Nojordari) Check",
            body = "Uses live Android APIs to audit Device Administrators, Accessibility Services, Notification Listeners (OTP access), USB Debugging (ADB), and spyware permission clusters.",
            icon = Icons.Rounded.Visibility,
        ),
        PrivacySection(
            title = "App Manifest & Install Scanner",
            body = "Inspects AndroidManifest exported components, permissions, targetSdk, debug flags, installer source (Play Store vs sideload), brand impersonation, and embedded metadata URLs. Opens Android's official Uninstall confirmation dialog (ACTION_DELETE) because standard apps cannot silently remove other apps.",
            icon = Icons.Rounded.Apps,
        ),
        PrivacySection(
            title = "Firebase-Free Pluggable Cloud Threat Feed",
            body = "You can plug in ANY HTTPS JSON threat feed URL (GitHub raw, Cloudflare Workers, S3, or custom REST API) from Rules → Threat DB without needing Firebase. Enforces HTTPS-only and a 2 MB payload limit.",
            icon = Icons.Rounded.CloudSync,
        ),
        PrivacySection(
            title = "Google Play Permissions Compliance",
            body = "• Prominent disclosure dialog is shown before requesting SMS runtime permissions.\n" +
                "• Play Store publishing requires Permissions Declaration Forms for RECEIVE_SMS, READ_SMS, and QUERY_ALL_PACKAGES.\n" +
                "• See GOOGLE_PLAY_COMPLIANCE.md in the project root for full submission templates.",
            icon = Icons.Rounded.Policy,
        ),
    )

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.action_back))
            }
            Text(
                text = "Privacy, OEM & Play Compliance",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Live OEM Compatibility Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(
                        1.dp,
                        if (oem.ignoringBatteryOptimizations) sec.safe.copy(alpha = 0.5f) else sec.suspicious.copy(alpha = 0.5f),
                    ),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = if (oem.ignoringBatteryOptimizations) Icons.Rounded.PhoneAndroid else Icons.Rounded.BatteryAlert,
                                contentDescription = null,
                                tint = if (oem.ignoringBatteryOptimizations) sec.safe else sec.suspicious,
                                modifier = Modifier.size(22.dp),
                            )
                            Column {
                                Text("Device Compatibility", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    text = "${oem.vendor.displayName} · Android ${oem.androidRelease} (API ${oem.sdkInt})",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Text(
                            text = if (oem.ignoringBatteryOptimizations) {
                                "Battery optimization: Unrestricted (ideal for background SMS & app-install scanning)."
                            } else {
                                "Battery optimization is active — Xiaomi, OPPO, Vivo, Realme, and Samsung may pause background receivers unless unrestricted."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (oem.ignoringBatteryOptimizations) sec.safe else sec.suspicious,
                        )
                        oem.steps.forEach { step ->
                            Text(
                                text = "• $step",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    runCatching {
                                        context.startActivity(OemCompatibilityHelper.buildOemAutostartIntent(context))
                                    }
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp),
                            ) {
                                Icon(Icons.Rounded.Settings, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Autostart")
                            }
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(OemCompatibilityHelper.buildBatterySettingsIntent())
                                    }
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp),
                            ) {
                                Text("Battery")
                            }
                        }
                    }
                }
            }

            items(sections) { section ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(section.icon, null, tint = sec.safe, modifier = Modifier.size(20.dp))
                            Text(section.title, style = MaterialTheme.typography.titleSmall)
                        }
                        Text(
                            text = section.body,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}
