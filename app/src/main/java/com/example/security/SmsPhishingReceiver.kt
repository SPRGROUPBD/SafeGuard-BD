package com.example.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import com.example.SafeGuardApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Automatically inspects incoming SMS messages on-device for phishing URLs, APK drops,
 * OTP/PIN scams, and Bangladesh financial brand spoofing.
 *
 * Privacy invariant: benign SMS messages are never persisted or transmitted.
 */
class SmsPhishingReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        if (messages.isEmpty()) return

        val app = context.applicationContext as? SafeGuardApp ?: return
        val grouped = linkedMapOf<String, StringBuilder>()
        var latestTimestamp = System.currentTimeMillis()
        for (msg in messages) {
            val sender = msg.originatingAddress ?: "Unknown"
            val builder = grouped.getOrPut(sender) { StringBuilder() }
            builder.append(msg.messageBody.orEmpty())
            if (msg.timestampMillis > 0) latestTimestamp = msg.timestampMillis
        }

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                app.container.securityRepository.ensureSeededAndLoadRules()
                val prefs = app.container.securityRepository.getPreferences()
                if (!prefs.smsAutoScanEnabled) return@launch

                for ((sender, bodyBuilder) in grouped) {
                    val result = app.container.smsAnalyzer.analyze(
                        sender = sender,
                        body = bodyBuilder.toString(),
                        timestampMs = latestTimestamp,
                    )
                    app.container.securityRepository.recordSmsScanned(result.shouldAlert)
                    LiveSmsMonitorBus.emit(
                        sender = sender,
                        body = bodyBuilder.toString(),
                        result = result,
                        isSimulated = false,
                        label = "Live Carrier SMS",
                        timestampMs = latestTimestamp,
                    )
                    if (result.shouldAlert) {
                        app.container.securityRepository.saveSmsThreat(result)
                        ThreatNotificationHelper.notifySmsThreat(context, result)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
