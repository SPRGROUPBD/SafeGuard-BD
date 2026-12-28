# SafeGuard BD — Google Play Compliance & Declaration Guide

This document describes the permission justifications, prominent disclosure implementation, Data Safety answers, and OEM real-device verification checklist required for distributing **SafeGuard BD** on Google Play.

> **Important honesty note:** Google Play strictly reviews `RECEIVE_SMS`, `READ_SMS`, and `QUERY_ALL_PACKAGES`. You must submit accurate **Permissions Declaration Forms** in Google Play Console and include a short demo video showing the Prominent Disclosure dialog and core security functionality. If a release track does not qualify for SMS/package-visibility exceptions, distribute via direct signed APK (e.g., GitHub Releases) or adjust permissions accordingly.

---

## 1. Declared Permissions & Core Justification

| Permission | Protection Level | Why It Is Required | Play Declaration Required? |
|---|---|---|---|
| `RECEIVE_SMS` | Runtime (Dangerous) | Real-time on-device scanning of incoming SMS messages for phishing links, APK drop lures, OTP/PIN theft, and blacklisted/spam senders. | **Yes** — SMS & Call Log Declaration Form |
| `READ_SMS` | Runtime (Dangerous) | User-triggered on-demand inbox audit to identify previously received phishing or spam SMS messages. | **Yes** — SMS & Call Log Declaration Form |
| `QUERY_ALL_PACKAGES` | Install-time (Restricted) | Inspects installed non-system apps for manifest phishing URLs, dangerous permission clusters, installer source, and banking/MFS brand impersonation. | **Yes** — App Visibility / Broad Package Visibility Declaration |
| `REQUEST_DELETE_PACKAGES` | Install-time (Normal) | Opens Android's official system Uninstall confirmation dialog (`Intent.ACTION_DELETE`) when the user chooses to remove a flagged app. Never uninstalls silently. | **No** (user-confirmed system prompt) |
| `POST_NOTIFICATIONS` | Runtime (Android 13+) | Delivers immediate high-priority security alerts when phishing SMS or risky newly installed apps are detected. | **No** (standard runtime prompt) |
| `INTERNET` | Install-time (Normal) | Optional user-configured HTTPS JSON threat feed synchronization (`HttpJsonThreatFeedProvider`). | **No** |

### Explicitly NOT Used
- **No `BIND_VPN_SERVICE` / `VpnService`** — normal web browsing and URLs are never intercepted or redirected.
- **No `AccessibilityService` or `DeviceAdminReceiver`** — app never automates uninstalls or hijacks user taps.
- **No `READ_MEDIA_IMAGES` / `READ_EXTERNAL_STORAGE` / `MANAGE_EXTERNAL_STORAGE`**.
- **No Firebase / third-party analytics or ad SDKs**.

---

## 2. Prominent Disclosure Flow (Implemented in App)

Before launching Android's runtime permission dialog for `RECEIVE_SMS` and `READ_SMS`, `MainActivity.kt` displays an in-app **SMS Security Disclosure** `AlertDialog` (persisted via `smsDisclosureAccepted` in local Room preferences):
1. Explains exactly which SMS permissions are requested (`RECEIVE_SMS`, `READ_SMS`).
2. Explains the single security purpose (phishing, APK drop, OTP/PIN scam, and spam sender detection).
3. States explicitly that **all scanning happens 100% locally on the device**, benign SMS messages are never stored or uploaded, and only flagged alerts remain in the local database.
4. Allows the user to decline ("Not Now") while retaining full access to the URL scanner, Spyware check, and App scanner.

---

## 3. Google Play Data Safety Form Answers

| Data Type | Collected / Shared? | Notes |
|---|---|---|
| SMS / MMS messages | **No** (not collected off-device) | Processed strictly in memory on-device. Benign messages are discarded immediately; flagged alert snippets are stored only in local app storage (`android:allowBackup="false"`). |
| Installed app list | **No** (not collected off-device) | Audited locally via `PackageManager` and never sent to any remote server. |
| Threat feed requests | Optional user-triggered HTTPS GET | If the user configures a custom HTTPS JSON threat feed URL, only a standard HTTPS GET request is made (no device ID, phone number, SMS body, or app list attached). |
| Encryption in transit | **Yes** | `HttpJsonThreatFeedProvider` strictly rejects non-`https://` URLs and caps payloads to 2 MB. |
| Data deletion | **Yes** | Users can clear alerts, delete domain/sender rules, or clear app storage / uninstall to erase all local data immediately. |

---

## 4. Play Console Declaration Text Templates

### SMS Permissions (`RECEIVE_SMS` / `READ_SMS`)
> SafeGuard BD is a dedicated personal mobile security and anti-phishing application for Bangladesh users. Its core anti-phishing feature requires `RECEIVE_SMS` and `READ_SMS` to scan incoming SMS messages (and optional user-triggered inbox scans) locally on-device for phishing links impersonating banks/MFS (bKash, Nagad, Rocket, Upay), APK drop lures, OTP/PIN theft scams, and user-blacklisted spam senders. No SMS content is ever uploaded to any server, and benign messages are never persisted. A prominent in-app disclosure is displayed before requesting these permissions.

### Package Visibility (`QUERY_ALL_PACKAGES`)
> SafeGuard BD's core device-security capability audits installed applications locally to detect manifest-embedded phishing URLs, banking/MFS brand impersonation, sideloaded apps from untrusted installers, exported components, legacy targetSdk risks, and dangerous spyware permission clusters (SMS + Accessibility + Boot + Overlay). When a risky app is found, the app alerts the user and opens Android's standard uninstall confirmation dialog (`Intent.ACTION_DELETE`). No installed app inventory leaves the device.

---

## 5. Real-Device Verification Matrix (Bangladesh Market OEMs)

Because Android OEM skins aggressively restrict background `BroadcastReceiver` execution and battery usage, verify the following on physical devices before release (supported in-app by `OemCompatibilityHelper`):

| Vendor / ROM | Key Settings to Verify | Test Scenarios |
|---|---|---|
| **Xiaomi / Redmi / POCO (MIUI / HyperOS)** | Security → Permissions → Autostart ON; Battery saver → "No restrictions"; Lock app in Recents. | Incoming phishing SMS alert while screen locked; newly sideloaded APK triggers notification & uninstall prompt; sender blacklist/whitelist precedence. |
| **OPPO (ColorOS)** | App Management → Battery → "Allow background activity"; Enable "Allow auto-launch"; Disable "Pause app activity if unused". | Same as above + reboot persistence of rules and Room database. |
| **Vivo / iQOO (Funtouch / OriginOS)** | Battery → Background power consumption → Allow; iManager → Autostart manager ON. | Verify `SmsPhishingReceiver` & `PackageInstallReceiver` trigger reliably after 30 min idle. |
| **Realme (Realme UI)** | App Battery usage → "Allow foreground & background activity"; Enable "Allow auto-launch"; Notifications ON. | Verify high-priority notification sound/action buttons on Android 13–15. |
| **Samsung (One UI)** | Apps → Battery → "Unrestricted"; Device Care → "Never sleeping apps". | Verify Galaxy Store vs. Chrome sideload installer attribution and `POST_NOTIFICATIONS` prompt. |

### Recommended Real-Phone Test Checklist
1. Send a benign SMS from a personal number → verify **no alert** and message is not saved.
2. Send a test phishing SMS (using safe `.invalid` test domains) → verify immediate notification & alert log entry.
3. Add a sender to **Blacklist** and send a normal SMS → verify spam alert triggers.
4. Add a sender to **Whitelist**:
   - Normal SMS → SAFE (no alert).
   - SMS containing a **confirmed phishing URL** → MUST still alert (whitelist override invariant).
5. Install a benign test APK via ADB/browser → verify `AppScanScreen` shows accurate `installerDisplayName`, `targetSdk`, and `exportedComponentCount`.
6. Configure an HTTPS JSON threat feed matching the schema in `ThreatFeedProvider.kt` → tap Sync → verify `Threat DB` updates and non-HTTPS URLs are rejected.
