package com.example.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.SafeGuardApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Automatically scans every newly installed or updated app on the device.
 * If phishing URLs, brand impersonation, or spyware/trojan patterns are detected:
 * 1. Saves threat alert to Room immediately.
 * 2. Posts a high-priority notification with a direct one-tap Uninstall button.
 * 3. Queues the flagged app for automatic warning dialog + Uninstall prompt when user opens SafeGuard BD.
 */
class PackageInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return

        val packageName = intent.data?.schemeSpecificPart ?: return
        if (packageName == context.packageName) return

        val app = context.applicationContext as? SafeGuardApp ?: return
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                app.container.securityRepository.ensureSeededAndLoadRules()
                val report = app.container.appScanner.scanSinglePackage(packageName) ?: return@launch
                app.container.securityRepository.recordAppScanned(report.shouldRecommendUninstall)
                if (report.shouldRecommendUninstall) {
                    app.container.securityRepository.saveAppThreat(report)
                    ThreatNotificationHelper.notifyAppThreat(context, report)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
