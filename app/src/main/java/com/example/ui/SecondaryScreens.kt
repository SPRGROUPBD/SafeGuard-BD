package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MarkEmailUnread
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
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
    val sec = SafeGuardTheme.securityColors
    val sections = listOf(
        PrivacySection(
            title = "No VPN & Zero URL Redirection",
            body = "SafeGuard BD does NOT use Android VpnService, does NOT route your network traffic, does NOT interfere with normal websites/URLs, and never installs root certificates.",
            icon = Icons.Rounded.Lock,
        ),
        PrivacySection(
            title = "On-Device SMS Phishing Guard",
            body = "Incoming SMS messages are inspected locally on your device for phishing links, OTP/PIN theft lures, and APK downloads. Safe SMS messages are never stored or uploaded anywhere. Permissions: RECEIVE_SMS & READ_SMS (requires Google Play declaration if publishing to Play Store).",
            icon = Icons.Rounded.MarkEmailUnread,
        ),
        PrivacySection(
            title = "Phone Surveillance (Nojordari) Check",
            body = "Audits real Android OS security signals: active Device Administrators, Accessibility Services, Notification Listeners (OTP reading risk), USB Debugging (ADB), and apps holding sensitive spyware permission combinations.",
            icon = Icons.Rounded.Visibility,
        ),
        PrivacySection(
            title = "Installed App Scanner & Uninstall Flow",
            body = "Listens to PACKAGE_ADDED and PACKAGE_REPLACED to automatically inspect newly installed or updated apps for embedded phishing URLs in metadata, bank/MFS brand impersonation, hidden launcher-less spyware, and trojan permission combos.\n\nAndroid OS blocks silent background uninstallation by normal apps. When a risky app is found, SafeGuard BD alerts you immediately and opens Android's official Uninstall confirmation dialog (ACTION_DELETE).",
            icon = Icons.Rounded.Apps,
        ),
        PrivacySection(
            title = "Data Retention & Privacy",
            body = "All scanning runs 100% locally in Room (android:allowBackup=\"false\"). Only flagged threat alerts are saved with 7/30/90-day auto-pruning and one-tap Clear Alerts.",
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
                text = stringResource(R.string.action_security_docs),
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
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
