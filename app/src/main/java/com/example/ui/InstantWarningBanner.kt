package com.example.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.security.DomainThreatEngine
import com.example.security.SmsMonitorEvent
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

/**
 * Global instant phishing warning banner shown immediately whenever either
 * the real [com.example.security.SmsPhishingReceiver] or the automated
 * receiver simulation detects a malicious or suspicious incoming SMS.
 */
@Composable
fun InstantWarningBanner(
    event: SmsMonitorEvent?,
    showOpenMonitorButton: Boolean,
    onBlockSender: (String) -> Unit,
    onOpenMonitor: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AnimatedVisibility(
        visible = event != null,
        enter = slideInVertically(
            initialOffsetY = { -it },
            animationSpec = spring(
                dampingRatio = Spring.DampingRatioLowBouncy,
                stiffness = Spring.StiffnessMediumLow,
            ),
        ) + fadeIn(),
        exit = slideOutVertically(
            targetOffsetY = { -it },
            animationSpec = spring(stiffness = Spring.StiffnessMedium),
        ) + fadeOut(),
        modifier = modifier,
    ) {
        if (event != null) {
            val sec = SafeGuardTheme.securityColors
            val isMalicious = event.result.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS
            val accent = if (isMalicious) sec.malicious else sec.suspicious
            val container = if (isMalicious) sec.maliciousContainer else sec.suspiciousContainer
            val onContainer = if (isMalicious) sec.onMaliciousContainer else sec.onSuspiciousContainer
            val headline = if (isMalicious) "PHISHING SMS DETECTED" else "SUSPICIOUS SMS ALERT"
            val flaggedUrl = event.result.flaggedUrls.firstOrNull()?.normalizedDomain
                ?: event.result.extractedUrls.firstOrNull()

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp)
                    .testTag("instant_warning_banner"),
                shape = RoundedCornerShape(18.dp),
                color = container,
                shadowElevation = 6.dp,
                border = BorderStroke(1.5.dp, accent.copy(alpha = 0.85f)),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(
                            Brush.horizontalGradient(
                                colors = listOf(
                                    accent.copy(alpha = 0.22f),
                                    container.copy(alpha = 0.96f),
                                ),
                            ),
                        ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 6.dp, top = 10.dp, bottom = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = if (isMalicious) Icons.Rounded.GppBad else Icons.Rounded.WarningAmber,
                                contentDescription = headline,
                                tint = accent,
                                modifier = Modifier.size(22.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        text = headline,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold,
                                        color = onContainer,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = accent.copy(alpha = 0.2f),
                                        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
                                    ) {
                                        Text(
                                            text = if (event.isSimulated) "SIM" else "LIVE",
                                            style = MaterialTheme.typography.labelSmall.copy(
                                                fontFamily = JetBrainsMonoFontFamily,
                                            ),
                                            color = onContainer,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                        )
                                    }
                                }
                                Text(
                                    text = "From ${event.sender} · Risk ${event.result.riskScore}/100",
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily,
                                    ),
                                    color = onContainer.copy(alpha = 0.85f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(
                                onClick = onDismiss,
                                modifier = Modifier.testTag("dismiss_warning_banner_button"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "Dismiss warning banner",
                                    tint = onContainer,
                                )
                            }
                        }

                        if (!flaggedUrl.isNullOrBlank()) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.72f),
                                border = BorderStroke(1.dp, accent.copy(alpha = 0.4f)),
                                modifier = Modifier.padding(end = 8.dp),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.LinkOff,
                                        contentDescription = "Flagged malicious link",
                                        tint = accent,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Text(
                                        text = flaggedUrl,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontFamily = JetBrainsMonoFontFamily,
                                        ),
                                        color = accent,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }

                        Text(
                            text = event.result.reasons.firstOrNull() ?: event.bodyPreview,
                            style = MaterialTheme.typography.bodySmall,
                            color = onContainer.copy(alpha = 0.92f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(end = 8.dp),
                        )

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(end = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Button(
                                onClick = { onBlockSender(event.sender) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = accent,
                                    contentColor = MaterialTheme.colorScheme.surface,
                                ),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("banner_block_sender_button"),
                            ) {
                                Icon(Icons.Rounded.Block, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Block Sender", maxLines = 1)
                            }
                            if (showOpenMonitorButton) {
                                OutlinedButton(
                                    onClick = onOpenMonitor,
                                    border = BorderStroke(1.dp, onContainer.copy(alpha = 0.5f)),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("banner_open_monitor_button"),
                                ) {
                                    Text("View Monitor", color = onContainer, maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
