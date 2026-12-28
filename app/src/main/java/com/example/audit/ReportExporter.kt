package com.example.audit

import android.content.Context
import android.graphics.Color
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import android.net.Uri
import com.example.data.local.ScanSessionEntity
import com.example.data.local.VulnerabilityFindingEntity
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Generates real PDF, HTML, and JSON security assessment reports for SafeGuard BD (SPR IT ZONE).
 */
object ReportExporter {

    private fun fmtTime(ms: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(ms))

    fun toJsonReport(
        scan: ScanSessionEntity,
        findings: List<VulnerabilityFindingEntity>,
    ): String {
        val root = JSONObject().apply {
            put("platform", "SafeGuard BD AI Security Agent")
            put("developerBrand", "SPR IT ZONE")
            put("generatedAt", fmtTime(System.currentTimeMillis()))
            put("disclaimer", AuditScoring.DISCLAIMER_EN)
            put(
                "scan",
                JSONObject().apply {
                    put("id", scan.id)
                    put("scanType", scan.scanType)
                    put("targetName", scan.targetName)
                    put("targetDetail", scan.targetDetail)
                    put("securityScore", scan.securityScore)
                    put("totalFindings", scan.totalFindings)
                    put("critical", scan.criticalCount)
                    put("high", scan.highCount)
                    put("medium", scan.mediumCount)
                    put("low", scan.lowCount)
                    put("informational", scan.infoCount)
                    put("engineVersion", scan.engineVersion)
                    put("aiEnriched", scan.aiEnriched)
                    put("fixedSincePrevious", scan.fixedSincePrevious)
                    put("summaryEn", scan.summaryEn)
                    put("summaryBn", scan.summaryBn)
                    put("completedAt", fmtTime(scan.completedAtMs))
                },
            )
            put(
                "findings",
                JSONArray().apply {
                    findings.forEach { f ->
                        put(
                            JSONObject().apply {
                                put("ruleId", f.ruleId)
                                put("severity", f.severity)
                                put("titleEn", f.titleEn)
                                put("titleBn", f.titleBn)
                                put("descriptionEn", f.descriptionEn)
                                put("descriptionBn", f.descriptionBn)
                                put("affectedFile", f.affectedFile)
                                put("location", f.location)
                                put("evidence", f.evidence)
                                put("impactEn", f.impactEn)
                                put("confidenceScore", f.confidenceScore)
                                put("confirmed", f.confirmed)
                                put("falsePositiveAssessment", f.falsePositiveNoteEn)
                                put("owaspCategory", f.owaspCategory)
                                put("cweId", f.cweId)
                                put("remediationEn", f.remediationEn)
                                put("remediationBn", f.remediationBn)
                                put("secureCodeExample", f.secureCodeExample)
                                if (f.aiNote.isNotBlank()) put("aiAdvisorNote", f.aiNote)
                            },
                        )
                    }
                },
            )
        }
        return root.toString(2)
    }

    fun toHtmlReport(
        scan: ScanSessionEntity,
        findings: List<VulnerabilityFindingEntity>,
    ): String {
        fun esc(text: String) = text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")

        val rows = findings.joinToString("\n") { f ->
            val color = when (f.severity) {
                "CRITICAL" -> "#ef4444"
                "HIGH" -> "#f97316"
                "MEDIUM" -> "#eab308"
                "LOW" -> "#38bdf8"
                else -> "#94a3b8"
            }
            """
            <article class="card">
              <div class="head">
                <span class="badge" style="background:${color}22;color:$color;border:1px solid ${color}55">${esc(f.severity)}</span>
                <span class="meta">${esc(f.cweId)} · ${esc(f.owaspCategory)} · Confidence ${f.confidenceScore}%</span>
              </div>
              <h3>${esc(f.titleEn)} <small>(${esc(f.titleBn)})</small></h3>
              <p><strong>File / Location:</strong> <code>${esc(f.affectedFile)} (${esc(f.location)})</code></p>
              <p>${esc(f.descriptionEn)}</p>
              <p class="bn">${esc(f.descriptionBn)}</p>
              <p><strong>Evidence:</strong> <code>${esc(f.evidence)}</code></p>
              <p><strong>Impact:</strong> ${esc(f.impactEn)}</p>
              <p><strong>False-Positive Check:</strong> ${esc(f.falsePositiveNoteEn)}</p>
              <p><strong>Fix:</strong> ${esc(f.remediationEn)}</p>
              <pre>${esc(f.secureCodeExample)}</pre>
              ${if (f.aiNote.isNotBlank()) "<div class='ai'><strong>AI Advisor Note:</strong> ${esc(f.aiNote)}</div>" else ""}
            </article>
            """.trimIndent()
        }

        return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="UTF-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>SafeGuard BD Security Report — ${esc(scan.targetName)}</title>
          <style>
            body{font-family:system-ui,-apple-system,sans-serif;background:#0a141e;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}
            .wrap{max-width:960px;margin:auto}
            .hero{background:#112233;border:1px solid #1e3a5f;border-radius:16px;padding:20px;margin-bottom:20px}
            .kpis{display:flex;flex-wrap:wrap;gap:12px;margin-top:12px}
            .kpi{background:#0b1724;border:1px solid #1e3a5f;border-radius:10px;padding:10px 14px;min-width:110px}
            .card{background:#112233;border:1px solid #1e3a5f;border-radius:14px;padding:16px;margin-bottom:14px}
            .head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
            .badge{font-size:12px;font-weight:700;padding:3px 8px;border-radius:6px}
            .meta,.bn{font-size:13px;color:#94a3b8}
            code{background:#081018;padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:12px}
            pre{background:#081018;border:1px solid #1e3a5f;padding:10px;border-radius:8px;overflow:auto;font-size:12px}
            .ai{background:#0b2b26;border:1px solid #10b98166;border-radius:8px;padding:10px;margin-top:8px}
            .disc{font-size:12px;color:#f59e0b;margin-top:10px}
          </style>
        </head>
        <body>
          <div class="wrap">
            <section class="hero">
              <h1>SafeGuard BD — Security Assessment Report</h1>
              <div class="meta">Developer Brand: SPR IT ZONE · Engine: ${esc(scan.engineVersion)} · ${esc(fmtTime(scan.completedAtMs))}</div>
              <p><strong>Target:</strong> ${esc(scan.targetName)} (${esc(scan.targetDetail)})</p>
              <p>${esc(scan.summaryEn)}</p>
              <div class="kpis">
                <div class="kpi"><strong>Score</strong><br/>${scan.securityScore}/100</div>
                <div class="kpi"><strong>Total</strong><br/>${scan.totalFindings}</div>
                <div class="kpi"><strong>Critical</strong><br/>${scan.criticalCount}</div>
                <div class="kpi"><strong>High</strong><br/>${scan.highCount}</div>
                <div class="kpi"><strong>Medium</strong><br/>${scan.mediumCount}</div>
                <div class="kpi"><strong>Low/Info</strong><br/>${scan.lowCount + scan.infoCount}</div>
              </div>
              <p class="disc">${esc(AuditScoring.DISCLAIMER_EN)}</p>
            </section>
            ${rows.ifBlank { "<div class='card'><p>No static/passive findings matched in this scan.</p></div>" }}
          </div>
        </body>
        </html>
        """.trimIndent()
    }

    fun writePdfReport(
        context: Context,
        uri: Uri,
        scan: ScanSessionEntity,
        findings: List<VulnerabilityFindingEntity>,
    ) {
        val pdf = PdfDocument()
        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f
        var pageNumber = 1
        var page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
        var canvas = page.canvas
        var y = 48f

        val titlePaint = Paint().apply {
            color = Color.rgb(10, 20, 30)
            textSize = 18f
            isFakeBoldText = true
        }
        val bodyPaint = Paint().apply {
            color = Color.rgb(40, 50, 65)
            textSize = 10.5f
        }
        val headingPaint = Paint().apply {
            color = Color.rgb(5, 110, 90)
            textSize = 12f
            isFakeBoldText = true
        }
        val mutedPaint = Paint().apply {
            color = Color.rgb(100, 116, 139)
            textSize = 9.5f
        }

        fun ensureSpace(needed: Float) {
            if (y + needed > pageHeight - 40f) {
                pdf.finishPage(page)
                pageNumber++
                page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
                canvas = page.canvas
                y = 48f
            }
        }

        fun drawWrapped(text: String, paint: Paint, lineHeight: Float = 14f) {
            val maxChars = 84
            text.split('\n').forEach { paragraph ->
                var start = 0
                if (paragraph.isEmpty()) {
                    y += lineHeight
                }
                while (start < paragraph.length) {
                    val end = (start + maxChars).coerceAtMost(paragraph.length)
                    ensureSpace(lineHeight)
                    canvas.drawText(paragraph.substring(start, end), margin, y, paint)
                    y += lineHeight
                    start = end
                }
            }
        }

        drawWrapped("SafeGuard BD — Security Assessment Report", titlePaint, 24f)
        drawWrapped("SPR IT ZONE · Engine: ${scan.engineVersion} · ${fmtTime(scan.completedAtMs)}", mutedPaint, 14f)
        y += 6f
        drawWrapped("Target: ${scan.targetName} (${scan.targetDetail})", bodyPaint)
        drawWrapped(
            "Security Score: ${scan.securityScore}/100 | Total: ${scan.totalFindings} " +
                "(Critical: ${scan.criticalCount}, High: ${scan.highCount}, Medium: ${scan.mediumCount}, Low: ${scan.lowCount}, Info: ${scan.infoCount})",
            headingPaint,
            16f,
        )
        drawWrapped(scan.summaryEn, bodyPaint)
        y += 10f

        if (findings.isEmpty()) {
            drawWrapped("No static/passive vulnerabilities matched in this scan.", bodyPaint)
        } else {
            findings.forEachIndexed { idx, f ->
                ensureSpace(96f)
                drawWrapped("${idx + 1}. [${f.severity}] ${f.titleEn}", headingPaint, 15f)
                drawWrapped("${f.cweId} | ${f.owaspCategory} | Confidence: ${f.confidenceScore}%", mutedPaint, 13f)
                drawWrapped("File: ${f.affectedFile} (${f.location})", bodyPaint)
                drawWrapped("Evidence: ${f.evidence}", bodyPaint)
                drawWrapped("Fix: ${f.remediationEn}", bodyPaint)
                drawWrapped("Code: ${f.secureCodeExample}", mutedPaint, 12f)
                y += 8f
            }
        }

        pdf.finishPage(page)
        context.contentResolver.openOutputStream(uri)?.use { out ->
            pdf.writeTo(out)
        } ?: error("Could not open export output stream.")
        pdf.close()
    }
}
