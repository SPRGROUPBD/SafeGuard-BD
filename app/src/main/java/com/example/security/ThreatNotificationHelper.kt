package com.example.security

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R

/**
 * Posts high-priority security alerts for SMS phishing and dangerous app installs.
 * Includes direct one-tap Android Uninstall confirmation action (`Intent.ACTION_DELETE`).
 */
object ThreatNotificationHelper {

    private const val SMS_NOTIF_BASE_ID = 7100
    private const val APP_NOTIF_BASE_ID = 8200

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return

        val smsChannel = NotificationChannel(
            context.getString(R.string.notif_channel_sms_id),
            context.getString(R.string.notif_channel_sms_name),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = context.getString(R.string.notif_channel_sms_desc)
            enableVibration(true)
        }

        val appChannel = NotificationChannel(
            context.getString(R.string.notif_channel_app_id),
            context.getString(R.string.notif_channel_app_name),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = context.getString(R.string.notif_channel_app_desc)
            enableVibration(true)
        }

        manager.createNotificationChannel(smsChannel)
        manager.createNotificationChannel(appChannel)
    }

    fun notifySmsThreat(context: Context, result: SmsPhishingAnalyzer.SmsScanResult) {
        if (!canPostNotifications(context)) return
        ensureChannels(context)

        val openIntent = PendingIntent.getActivity(
            context,
            SMS_NOTIF_BASE_ID,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(EXTRA_OPEN_TAB, "SMS")
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (result.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
            "Phishing SMS Blocked / Alert"
        } else {
            "Suspicious SMS Detected"
        }
        val firstUrl = result.flaggedUrls.firstOrNull()?.normalizedDomain
        val text = buildString {
            append("From ${result.sender}")
            if (!firstUrl.isNullOrBlank()) append(" · $firstUrl")
            result.reasons.firstOrNull()?.let { append(" — $it") }
        }

        val notification = NotificationCompat.Builder(context, context.getString(R.string.notif_channel_sms_id))
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()

        runCatching {
            NotificationManagerCompat.from(context).notify(
                SMS_NOTIF_BASE_ID + (result.sender.hashCode() and 0xFF),
                notification,
            )
        }
    }

    fun notifyAppThreat(context: Context, report: InstalledAppScanner.AppScanReport) {
        if (!canPostNotifications(context)) return
        ensureChannels(context)

        val openIntent = PendingIntent.getActivity(
            context,
            APP_NOTIF_BASE_ID + (report.packageName.hashCode() and 0xFF),
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(EXTRA_OPEN_TAB, "APPS")
                putExtra(EXTRA_FLAGGED_PACKAGE, report.packageName)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val uninstallIntent = PendingIntent.getActivity(
            context,
            APP_NOTIF_BASE_ID + 500 + (report.packageName.hashCode() and 0xFF),
            Intent(Intent.ACTION_DELETE, Uri.parse("package:${report.packageName}")).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (report.threatClass == DomainThreatEngine.ThreatClass.MALICIOUS) {
            "Dangerous App Detected: ${report.appLabel}"
        } else {
            "Risky App Installed: ${report.appLabel}"
        }
        val detail = report.findings.firstOrNull()?.detail
            ?: "Tap Uninstall to remove this app safely via Android."

        val notification = NotificationCompat.Builder(context, context.getString(R.string.notif_channel_app_id))
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .addAction(0, context.getString(R.string.action_uninstall), uninstallIntent)
            .build()

        runCatching {
            NotificationManagerCompat.from(context).notify(
                APP_NOTIF_BASE_ID + (report.packageName.hashCode() and 0xFF),
                notification,
            )
        }
    }

    private fun canPostNotifications(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    const val EXTRA_OPEN_TAB = "extra_open_tab"
    const val EXTRA_FLAGGED_PACKAGE = "extra_flagged_package"
}
