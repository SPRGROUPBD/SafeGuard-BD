package com.example.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.audit.AuditSeverity
import com.example.data.local.ScanSessionEntity
import com.example.data.local.VulnerabilityFindingEntity
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SafeGuardTheme

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuditReportScreen(
    scan: ScanSessionEntity,
    findings: List<VulnerabilityFindingEntity>,
    enrichingFindingId: Long?,
    isBn: Boolean,
    onBack: () -> Unit,
    onEnrichFinding: (VulnerabilityFindingEntity) -> Unit,
    onExport: (Uri, String) -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onBack)
    val context = LocalContext.current
    val sec = SafeGuardTheme.securityColors
    var pendingFormat by remember { mutableStateOf("JSON") }

    val safeBase = remember(scan.targetName) {
        scan.targetName.replace(Regex("[^a-zA-Z0-9._-]"), "_").take(32).ifBlank { "report" }
    }

    val createDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { uri ->
        if (uri != null) {
            onExport(uri, pendingFormat)
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack, modifier = Modifier.testTag("report_back_button")) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = if (isBn) "পিছনে যান" else "Back",
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = if (isBn) "সিকিউরিটি রিপোর্ট" else "Security Report",
                            style = MaterialTheme.typography.titleLarge,
                        )
                        Text(
                            text = "${scan.targetName} · SPR IT ZONE",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Executive summary + export buttons
            item {
                val scoreColor = when {
                    scan.securityScore >= 80 -> sec.safe
                    scan.securityScore >= 55 -> sec.suspicious
                    else -> sec.malicious
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, scoreColor.copy(alpha = 0.45f)),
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
                                    text = if (isBn) "নিরাপত্তা স্কোর" else "Security Score",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = "${scan.securityScore} / 100",
                                    style = MaterialTheme.typography.headlineMedium.copy(
                                        fontFamily = JetBrainsMonoFontFamily,
                                    ),
                                    fontWeight = FontWeight.Bold,
                                    color = scoreColor,
                                )
                                if (scan.previousScanId != null) {
                                    Text(
                                        text = if (isBn) {
                                            "আগের স্ক্যানের তুলনায় ${scan.fixedSincePrevious}টি ফিক্স হয়েছে"
                                        } else {
                                            "${scan.fixedSincePrevious} issue(s) resolved since previous scan"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = sec.safe,
                                    )
                                }
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text(
                                    text = "${scan.totalFindings} ${if (isBn) "টি ঝুঁকি" else "findings"}",
                                    style = MaterialTheme.typography.titleSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily,
                                    ),
                                )
                                Text(
                                    text = scan.engineVersion,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        // Severity distribution bar
                        SeverityBar(scan = scan)

                        Text(
                            text = if (isBn) scan.summaryBn else scan.summaryEn,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        // Export actions (PDF, HTML, JSON)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Button(
                                onClick = {
                                    pendingFormat = "PDF"
                                    createDocLauncher.launch("safeguard_${safeBase}.pdf")
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("export_pdf_button"),
                            ) {
                                Icon(Icons.Rounded.PictureAsPdf, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("PDF", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = {
                                    pendingFormat = "HTML"
                                    createDocLauncher.launch("safeguard_${safeBase}.html")
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("export_html_button"),
                            ) {
                                Icon(Icons.Rounded.Code, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("HTML", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = {
                                    pendingFormat = "JSON"
                                    createDocLauncher.launch("safeguard_${safeBase}.json")
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("export_json_button"),
                            ) {
                                Icon(Icons.Rounded.Download, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("JSON", maxLines = 1)
                            }
                        }
                    }
                }
            }

            if (findings.isEmpty()) {
                item {
                    InfoNoticeBanner(
                        message = if (isBn) {
                            "কোনো স্ট্যাটিক/প্যাসিভ প্যাটার্ন মেলেনি। মনে রাখবেন, এটি ১০০% নিরাপদ থাকার নিশ্চয়তা নয়।"
                        } else {
                            "No static or passive vulnerability patterns matched. Remember: no automated scan guarantees 100% security."
                        },
                        isWarning = false,
                    )
                }
            } else {
                items(findings, key = { it.id }) { finding ->
                    FindingDetailCard(
                        finding = finding,
                        isBn = isBn,
                        isEnriching = enrichingFindingId == finding.id,
                        onEnrich = { onEnrichFinding(finding) },
                    )
                }
            }
        }
    }
}

@Composable
private fun SeverityBar(scan: ScanSessionEntity) {
    val total = scan.totalFindings.coerceAtLeast(1)
    val sec = SafeGuardTheme.securityColors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(10.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow),
    ) {
        if (scan.criticalCount > 0) Box(Modifier.weight(scan.criticalCount.toFloat() / total).height(10.dp).background(sec.malicious))
        if (scan.highCount > 0) Box(Modifier.weight(scan.highCount.toFloat() / total).height(10.dp).background(Color(0xFFF97316)))
        if (scan.mediumCount > 0) Box(Modifier.weight(scan.mediumCount.toFloat() / total).height(10.dp).background(sec.suspicious))
        if (scan.lowCount > 0) Box(Modifier.weight(scan.lowCount.toFloat() / total).height(10.dp).background(sec.unknown))
        if (scan.infoCount > 0) Box(Modifier.weight(scan.infoCount.toFloat() / total).height(10.dp).background(MaterialTheme.colorScheme.outline))
    }
    Text(
        text = "Critical ${scan.criticalCount} · High ${scan.highCount} · Medium ${scan.mediumCount} · Low ${scan.lowCount} · Info ${scan.infoCount}",
        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun FindingDetailCard(
    finding: VulnerabilityFindingEntity,
    isBn: Boolean,
    isEnriching: Boolean,
    onEnrich: () -> Unit,
) {
    val sec = SafeGuardTheme.securityColors
    val severity = AuditSeverity.fromString(finding.severity)
    val accent = when (severity) {
        AuditSeverity.CRITICAL -> sec.malicious
        AuditSeverity.HIGH -> Color(0xFFF97316)
        AuditSeverity.MEDIUM -> sec.suspicious
        AuditSeverity.LOW -> sec.unknown
        AuditSeverity.INFORMATIONAL -> MaterialTheme.colorScheme.outline
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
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
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = accent.copy(alpha = 0.18f),
                ) {
                    Text(
                        text = if (isBn) severity.labelBn else severity.labelEn,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
                Text(
                    text = "${finding.cweId} · ${finding.confidenceScore}% · ${if (finding.confirmed) "CONFIRMED" else "POTENTIAL"}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = if (isBn) finding.titleBn else finding.titleEn,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "${finding.owaspCategory} · ${finding.affectedFile} (${finding.location})",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                text = if (isBn) finding.descriptionBn else finding.descriptionEn,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
            ) {
                Text(
                    text = "Evidence: ${finding.evidence}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(10.dp),
                )
            }
            Text(
                text = (if (isBn) "প্রভাব: " else "Impact: ") + (if (isBn) finding.impactBn else finding.impactEn),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = (if (isBn) "False-Positive যাচাই: " else "FP Check: ") + (if (isBn) finding.falsePositiveNoteBn else finding.falsePositiveNoteEn),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = (if (isBn) "সমাধান: " else "Fix: ") + (if (isBn) finding.remediationBn else finding.remediationEn),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = sec.safe,
            )
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Text(
                    text = finding.secureCodeExample,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(10.dp),
                )
            }

            if (finding.aiNote.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = sec.safeContainer.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, sec.safe.copy(alpha = 0.4f)),
                ) {
                    Text(
                        text = "AI Advisor:\n${finding.aiNote}",
                        style = MaterialTheme.typography.bodySmall,
                        color = sec.onSafeContainer,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                    )
                }
            }

            OutlinedButton(
                onClick = onEnrich,
                enabled = !isEnriching,
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                if (isEnriching) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.AutoAwesome, null, modifier = Modifier.size(16.dp))
                }
                Spacer(Modifier.width(6.dp))
                Text(if (isBn) "AI বিশ্লেষণ (Pluggable LLM)" else "Explain with LLM Advisor")
            }
        }
    }
}
