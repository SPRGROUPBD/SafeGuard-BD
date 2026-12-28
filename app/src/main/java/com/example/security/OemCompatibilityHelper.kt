package com.example.security

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import java.util.Locale

/**
 * Checks real device manufacturer/ROM compatibility and battery-optimization state
 * for Xiaomi (MIUI/HyperOS), OPPO (ColorOS), Vivo (Funtouch/OriginOS), Realme (Realme UI),
 * and Samsung (One UI) so background SMS & App Install receivers stay active.
 */
object OemCompatibilityHelper {

    enum class OemVendor(val displayName: String) {
        XIAOMI("Xiaomi / Redmi / POCO (MIUI / HyperOS)"),
        OPPO("OPPO (ColorOS)"),
        VIVO("Vivo / iQOO (Funtouch / OriginOS)"),
        REALME("Realme (Realme UI)"),
        SAMSUNG("Samsung (One UI)"),
        GENERIC("Android Standard"),
    }

    data class OemGuidance(
        val vendor: OemVendor,
        val manufacturerRaw: String,
        val androidRelease: String,
        val sdkInt: Int,
        val ignoringBatteryOptimizations: Boolean,
        val steps: List<String>,
    )

    fun detectVendor(
        manufacturer: String = Build.MANUFACTURER,
        brand: String = Build.BRAND,
    ): OemVendor {
        val combined = "$manufacturer $brand".lowercase(Locale.ROOT)
        return when {
            combined.contains("xiaomi") || combined.contains("redmi") || combined.contains("poco") -> OemVendor.XIAOMI
            combined.contains("realme") -> OemVendor.REALME
            combined.contains("oppo") || combined.contains("oneplus") -> OemVendor.OPPO
            combined.contains("vivo") || combined.contains("iqoo") -> OemVendor.VIVO
            combined.contains("samsung") -> OemVendor.SAMSUNG
            else -> OemVendor.GENERIC
        }
    }

    fun inspectDevice(context: Context): OemGuidance {
        val vendor = detectVendor()
        val pm = context.getSystemService(PowerManager::class.java)
        val ignoring = runCatching {
            pm?.isIgnoringBatteryOptimizations(context.packageName) ?: false
        }.getOrDefault(false)

        val steps = when (vendor) {
            OemVendor.XIAOMI -> listOf(
                "Open Security → Permissions → Autostart → enable SafeGuard BD.",
                "App Info → Battery saver → select 'No restrictions'.",
                "In Recent Apps, pull down SafeGuard BD and tap Lock to prevent killing.",
            )
            OemVendor.OPPO -> listOf(
                "Settings → Apps → App Management → SafeGuard BD → Battery usage → enable 'Allow background activity'.",
                "Enable 'Allow auto-launch' in Phone Manager / App Management.",
                "Disable 'Pause app activity if unused'.",
            )
            OemVendor.VIVO -> listOf(
                "Settings → Battery → Background power consumption management → allow SafeGuard BD.",
                "iManager → App Manager → Autostart manager → enable SafeGuard BD.",
                "Lock SafeGuard BD in Recent Apps if available.",
            )
            OemVendor.REALME -> listOf(
                "Settings → Apps → SafeGuard BD → Battery usage → enable 'Allow foreground & background activity'.",
                "Enable 'Allow auto-launch' inside App Management.",
                "Keep notifications enabled for instant SMS/app alerts.",
            )
            OemVendor.SAMSUNG -> listOf(
                "Settings → Apps → SafeGuard BD → Battery → select 'Unrestricted'.",
                "Device Care → Battery → Background usage limits → add SafeGuard BD to 'Never sleeping apps'.",
                "Ensure SMS & Notification permissions remain active.",
            )
            OemVendor.GENERIC -> listOf(
                "Set SafeGuard BD battery usage to 'Unrestricted' so background SMS & app-install scans work reliably.",
                "Keep POST_NOTIFICATIONS, RECEIVE_SMS, and READ_SMS granted.",
            )
        }

        return OemGuidance(
            vendor = vendor,
            manufacturerRaw = Build.MANUFACTURER,
            androidRelease = Build.VERSION.RELEASE ?: "",
            sdkInt = Build.VERSION.SDK_INT,
            ignoringBatteryOptimizations = ignoring,
            steps = steps,
        )
    }

    /**
     * Opens the best available OEM Autostart / Background Activity screen, falling back
     * safely to the app's Android App Info screen.
     */
    fun buildOemAutostartIntent(context: Context): Intent {
        val vendor = detectVendor()
        val candidates = when (vendor) {
            OemVendor.XIAOMI -> listOf(
                ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
            )
            OemVendor.OPPO, OemVendor.REALME -> listOf(
                ComponentName("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"),
                ComponentName("com.oplus.safecenter", "com.oplus.safecenter.startupapp.StartupAppListActivity"),
            )
            OemVendor.VIVO -> listOf(
                ComponentName("com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"),
                ComponentName("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity"),
            )
            OemVendor.SAMSUNG -> listOf(
                ComponentName("com.samsung.android.lool", "com.samsung.android.sm.battery.ui.BatteryActivity"),
                ComponentName("com.samsung.android.sm", "com.samsung.android.sm.ui.battery.BatteryActivity"),
            )
            OemVendor.GENERIC -> emptyList()
        }

        val pm = context.packageManager
        for (component in candidates) {
            val intent = Intent().setComponent(component).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (pm.resolveActivity(intent, 0) != null) {
                return intent
            }
        }
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    fun buildBatterySettingsIntent(): Intent {
        return Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
}
