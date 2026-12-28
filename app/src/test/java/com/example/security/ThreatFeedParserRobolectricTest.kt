package com.example.security

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ThreatFeedParserRobolectricTest {

    @Test
    fun `parseJsonFeed normalizes valid feed payload`() {
        val raw = """
            {
              "version": "2.2.0-test",
              "updatedAtMs": 1735300000000,
              "maliciousDomains": [" BAD-HOST.INVALID. ", "localhost"],
              "phishingDomains": ["Bkash-Fake.Invalid"],
              "suspiciousDomains": ["warn-site.top"],
              "safeDomains": ["Example.COM"],
              "spamSenders": ["+8801700000009", "   "]
            }
        """.trimIndent()

        val result = HttpJsonThreatFeedProvider.parseJsonFeed(raw)
        assertTrue(result is FeedUpdateResult.Success)
        val success = result as FeedUpdateResult.Success
        assertEquals("2.2.0-test", success.payload.version)
        assertEquals(setOf("bad-host.invalid"), success.payload.maliciousDomains)
        assertEquals(setOf("bkash-fake.invalid"), success.payload.phishingDomains)
        assertEquals(setOf("warn-site.top"), success.payload.suspiciousDomains)
        assertEquals(setOf("example.com"), success.payload.safeDomains)
        assertEquals(setOf("+8801700000009"), success.payload.spamSenders)
        assertEquals(5, success.importedCount)
    }

    @Test
    fun `parseJsonFeed rejects missing version empty entries and invalid json`() {
        val missingVersion = HttpJsonThreatFeedProvider.parseJsonFeed("""{"maliciousDomains":["evil.invalid"]}""")
        assertTrue(missingVersion is FeedUpdateResult.Failure)

        val emptyEntries = HttpJsonThreatFeedProvider.parseJsonFeed("""{"version":"1.0","maliciousDomains":[]}""")
        assertTrue(emptyEntries is FeedUpdateResult.Failure)

        val invalidJson = HttpJsonThreatFeedProvider.parseJsonFeed("{not-valid-json")
        assertTrue(invalidJson is FeedUpdateResult.Failure)
    }

    @Test
    fun `fetchLatestFeed rejects non-https URLs`() = runTest {
        val provider = HttpJsonThreatFeedProvider("http://example.com/feed.json")
        val result = provider.fetchLatestFeed()
        assertTrue(result is FeedUpdateResult.Failure)
        assertTrue((result as FeedUpdateResult.Failure).reason.contains("HTTPS", ignoreCase = true))
    }
}
