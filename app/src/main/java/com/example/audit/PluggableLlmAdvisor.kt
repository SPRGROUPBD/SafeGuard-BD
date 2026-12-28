package com.example.audit

import com.example.data.local.VulnerabilityFindingEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Pluggable HTTPS OpenAI-compatible LLM provider for defensive remediation guidance.
 *
 * Security & honesty invariants:
 * - Zero hardcoded API keys (API key stays strictly in memory for the current session)
 * - HTTPS-only endpoint validation
 * - Never fabricates findings or returns fake mock AI text when unconfigured
 */
class PluggableLlmAdvisor(
    private val client: OkHttpClient = defaultClient(),
) {

    sealed class AdvisorResult {
        data class Success(val explanation: String) : AdvisorResult()
        data class NotConfigured(val reason: String) : AdvisorResult()
        data class Failure(val reason: String) : AdvisorResult()
    }

    suspend fun explainFinding(
        endpointUrl: String,
        modelName: String,
        apiKey: String,
        finding: VulnerabilityFindingEntity,
        languageCode: String,
    ): AdvisorResult = withContext(Dispatchers.IO) {
        val cleanUrl = endpointUrl.trim()
        val cleanKey = apiKey.trim()
        if (cleanUrl.isEmpty() || cleanKey.isEmpty()) {
            return@withContext AdvisorResult.NotConfigured(
                if (languageCode == "BN") {
                    "কোনো AI প্রোভাইডার কনফিগার করা নেই। Settings থেকে HTTPS endpoint ও session API key দিন (ভুয়া AI উত্তর দেখানো হয় না)।"
                } else {
                    "No LLM provider configured. Enter an HTTPS OpenAI-compatible endpoint & session API key in Settings (no fake AI responses are generated)."
                },
            )
        }
        if (!cleanUrl.startsWith("https://", ignoreCase = true)) {
            return@withContext AdvisorResult.Failure("LLM endpoint URL must use HTTPS.")
        }

        val langInstruction = if (languageCode == "BN") {
            "Respond concisely in simple Bengali (with code snippets in English)."
        } else {
            "Respond concisely in clear English."
        }
        val prompt = buildString {
            appendLine("You are SafeGuard BD (by SPR IT ZONE), a defensive application security engineer.")
            appendLine("Never invent scan results and never claim an app is 100% secure.")
            appendLine(langInstruction)
            appendLine("Explain this confirmed/potential static finding, assess false-positive likelihood, why the fix matters, and provide a minimal secure code patch:")
            appendLine("Title: ${finding.titleEn}")
            appendLine("Severity: ${finding.severity} | CWE: ${finding.cweId} | OWASP: ${finding.owaspCategory}")
            appendLine("File: ${finding.affectedFile} (${finding.location})")
            appendLine("Evidence: ${finding.evidence.take(220)}")
        }

        val payload = JSONObject().apply {
            put("model", modelName.ifBlank { "gpt-4o-mini" })
            put("temperature", 0.2)
            put(
                "messages",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("role", "system")
                            put("content", "Defensive cybersecurity remediation assistant. Do not fabricate vulnerabilities.")
                        },
                    )
                    put(
                        JSONObject().apply {
                            put("role", "user")
                            put("content", prompt)
                        },
                    )
                },
            )
        }

        val request = try {
            Request.Builder()
                .url(cleanUrl)
                .header("Authorization", "Bearer $cleanKey")
                .header("Content-Type", "application/json")
                .post(payload.toString().toRequestBody("application/json; charset=utf-8".toMediaType()))
                .build()
        } catch (e: IllegalArgumentException) {
            return@withContext AdvisorResult.Failure("Invalid LLM endpoint URL: ${e.message}")
        }

        try {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    return@withContext AdvisorResult.Failure("LLM provider returned HTTP ${response.code}.")
                }
                val raw = response.body?.string().orEmpty()
                val json = JSONObject(raw)
                val text = json.optJSONArray("choices")
                    ?.optJSONObject(0)
                    ?.optJSONObject("message")
                    ?.optString("content", "")
                    ?.trim()
                    .orEmpty()
                if (text.isEmpty()) {
                    AdvisorResult.Failure("LLM response did not contain message content.")
                } else {
                    AdvisorResult.Success(text)
                }
            }
        } catch (e: Exception) {
            AdvisorResult.Failure("LLM request failed: ${e.message ?: "network error"}")
        }
    }

    companion object {
        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(35, TimeUnit.SECONDS)
            .callTimeout(45, TimeUnit.SECONDS)
            .build()
    }
}
