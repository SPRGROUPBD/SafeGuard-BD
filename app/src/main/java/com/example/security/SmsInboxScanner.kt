package com.example.security

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Telephony
import androidx.core.content.ContextCompat

/**
 * Scans the device's existing SMS inbox locally on-demand when READ_SMS permission is granted.
 * Privacy invariant: returns only flagged phishing/suspicious messages; benign SMS are discarded.
 */
class SmsInboxScanner(
    private val context: Context,
    private val analyzer: SmsPhishingAnalyzer,
) {
    data class InboxScanSummary(
        val permissionGranted: Boolean,
        val totalScanned: Int,
        val flaggedMessages: List<SmsPhishingAnalyzer.SmsScanResult>,
        val scannedAtMs: Long = System.currentTimeMillis(),
    )

    fun hasReadSmsPermission(): Boolean {
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_SMS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun scanRecentInbox(limit: Int = 150): InboxScanSummary {
        if (!hasReadSmsPermission()) {
            return InboxScanSummary(
                permissionGranted = false,
                totalScanned = 0,
                flaggedMessages = emptyList(),
            )
        }

        val flagged = mutableListOf<SmsPhishingAnalyzer.SmsScanResult>()
        var total = 0

        val projection = arrayOf(
            Telephony.Sms.Inbox.ADDRESS,
            Telephony.Sms.Inbox.BODY,
            Telephony.Sms.Inbox.DATE,
        )

        runCatching {
            context.contentResolver.query(
                Telephony.Sms.Inbox.CONTENT_URI,
                projection,
                null,
                null,
                "${Telephony.Sms.Inbox.DATE} DESC",
            )?.use { cursor ->
                val addrIdx = cursor.getColumnIndex(Telephony.Sms.Inbox.ADDRESS)
                val bodyIdx = cursor.getColumnIndex(Telephony.Sms.Inbox.BODY)
                val dateIdx = cursor.getColumnIndex(Telephony.Sms.Inbox.DATE)

                while (cursor.moveToNext() && total < limit) {
                    val sender = if (addrIdx >= 0) cursor.getString(addrIdx).orEmpty() else "Unknown"
                    val body = if (bodyIdx >= 0) cursor.getString(bodyIdx).orEmpty() else ""
                    val date = if (dateIdx >= 0) cursor.getLong(dateIdx) else System.currentTimeMillis()
                    total++
                    val result = analyzer.analyze(sender = sender, body = body, timestampMs = date)
                    if (result.shouldAlert) {
                        flagged.add(result)
                    }
                }
            }
        }

        return InboxScanSummary(
            permissionGranted = true,
            totalScanned = total,
            flaggedMessages = flagged.sortedByDescending { it.riskScore },
        )
    }
}
