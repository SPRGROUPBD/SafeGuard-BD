package com.example.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Firebase-free, provider-agnostic threat intelligence feed contract.
 * Any HTTPS JSON endpoint (Cloudflare Workers, GitHub raw, S3, custom REST API)
 * can implement this schema:
 *
 * {
 *   "version": "2.1.0",
 *   "updatedAtMs": 1735300000000,
 *   "maliciousDomains": ["bad-example.invalid"],
 *   "phishingDomains": ["phish-example.invalid"],
 *   "suspiciousDomains": ["warn-example.invalid"],
 *   "safeDomains": ["official.example.com"],
 *   "spamSenders": ["+8801700000001"]
 * }
 */
data class ThreatFeedPayload(
    val version: String,
    val updatedAtMs: Long,
    val maliciousDomains: Set<String>,
    val phishingDomains: Set<String>,
    val suspiciousDomains: Set<String>,
    val safeDomains: Set<String>,
    val spamSenders: Set<String>,
)

sealed class FeedUpdateResult {
    data class Success(val payload: ThreatFeedPayload, val importedCount: Int) : FeedUpdateResult()
    data class Failure(val reason: String) : FeedUpdateResult()
}

interface ThreatFeedProvider {
    suspend fun fetchLatestFeed(): FeedUpdateResult
}

/**
 * Production HTTPS-only JSON threat feed updater using OkHttp.
 * Security guards:
 * - Rejects non-HTTPS URLs (prevents MITM tampering of threat database)
 * - Caps response body size to 2 MB to prevent memory exhaustion
 * - Validates and normalizes every imported domain entry
 */
class HttpJsonThreatFeedProvider(
    private val feedUrl: String,
    private val client: OkHttpClient = defaultClient(),
) : ThreatFeedProvider {

    override suspend fun fetchLatestFeed(): FeedUpdateResult = withContext(Dispatchers.IO) {
        val trimmed = feedUrl.trim()
        if (trimmed.isEmpty()) {
            return@withContext FeedUpdateResult.Failure("No custom threat feed URL configured.")
        }
        if (!trimmed.startsWith("https://", ignoreCase = true)) {
            return@withContext FeedUpdateResult.Failure("Threat feed URL must use HTTPS for security.")
        }

        val request = try {
            Request.Builder()
                .url(trimmed)
                .header("Accept", "application/json")
                .header("User-Agent", "SafeGuardBD-Android/2.0")
                .get()
                .build()
        } catch (e: IllegalArgumentException) {
            return@withContext FeedUpdateResult.Failure("Invalid feed URL: ${e.message}")
        }

        try {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    return@withContext FeedUpdateResult.Failure("Feed server returned HTTP ${response.code}.")
                }
                val body = response.body ?: return@withContext FeedUpdateResult.Failure("Empty response from feed server.")
                val contentLength = body.contentLength()
                if (contentLength > MAX_FEED_BYTES) {
                    return@withContext FeedUpdateResult.Failure("Feed exceeds maximum allowed size (2 MB).")
                }
                val text = body.string()
                if (text.length > MAX_FEED_BYTES) {
                    return@withContext FeedUpdateResult.Failure("Feed payload exceeds 2 MB limit.")
                }
                parseJsonFeed(text)
            }
        } catch (e: Exception) {
            FeedUpdateResult.Failure("Could not reach threat feed: ${e.message ?: "network error"}")
        }
    }

    companion object {
        private const val MAX_FEED_BYTES = 2 * 1024 * 1024

        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .callTimeout(20, TimeUnit.SECONDS)
            .followSslRedirects(true)
            .build()

        /**
         * Pure JSON parser exposed for deterministic JVM unit tests.
         */
        fun parseJsonFeed(rawJson: String): FeedUpdateResult {
            return try {
                val obj = JSONObject(rawJson)
                val version = obj.optString("version", "").trim()
                if (version.isEmpty()) {
                    return FeedUpdateResult.Failure("Feed JSON missing required 'version' field.")
                }
                val updatedAt = obj.optLong("updatedAtMs", System.currentTimeMillis())
                val malicious = readDomainSet(obj.optJSONArray("maliciousDomains"))
                val phishing = readDomainSet(obj.optJSONArray("phishingDomains"))
                val suspicious = readDomainSet(obj.optJSONArray("suspiciousDomains"))
                val safe = readDomainSet(obj.optJSONArray("safeDomains"))
                val spamSenders = readStringSet(obj.optJSONArray("spamSenders"))

                val payload = ThreatFeedPayload(
                    version = version,
                    updatedAtMs = if (updatedAt > 0L) updatedAt else System.currentTimeMillis(),
                    maliciousDomains = malicious,
                    phishingDomains = phishing,
                    suspiciousDomains = suspicious,
                    safeDomains = safe,
                    spamSenders = spamSenders,
                )
                val total = malicious.size + phishing.size + suspicious.size + safe.size + spamSenders.size
                if (total == 0) {
                    return FeedUpdateResult.Failure("Feed JSON contained no valid domain or sender entries.")
                }
                FeedUpdateResult.Success(payload, total)
            } catch (e: Exception) {
                FeedUpdateResult.Failure("Invalid threat feed JSON: ${e.message}")
            }
        }

        private fun readDomainSet(array: JSONArray?): Set<String> {
            if (array == null) return emptySet()
            val out = linkedSetOf<String>()
            for (i in 0 until array.length()) {
                val raw = array.optString(i, "")
                DomainThreatEngine.normalizeDomain(raw)?.let { out.add(it) }
            }
            return out
        }

        private fun readStringSet(array: JSONArray?): Set<String> {
            if (array == null) return emptySet()
            val out = linkedSetOf<String>()
            for (i in 0 until array.length()) {
                val raw = array.optString(i, "").trim()
                if (raw.isNotEmpty() && raw.length <= 32) {
                    out.add(raw)
                }
            }
            return out
        }
    }
}
