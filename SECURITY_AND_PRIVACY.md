# SafeGuard BD — Security & Privacy Architecture (No-VPN Edition)

SafeGuard BD operates **without any VPN**, ensuring normal browsing and URLs are never redirected or interfered with.

## Core Modules

1. **On-Device SMS Phishing Guard (`SmsPhishingReceiver` + `SmsInboxScanner` + `SmsPhishingAnalyzer`)**
   - Automatically scans incoming SMS messages locally for phishing URLs, APK download drops, OTP/PIN theft lures, and Bangladesh banking/MFS scams (English, Bengali, and Banglish).
   - Benign SMS messages are never saved or uploaded.

2. **Phone Surveillance / Nojordari Check (`SpywareDetector`)**
   - Audits real Android OS APIs: active Device Administrators, active Accessibility Services, active Notification Listeners (OTP readers), USB Debugging (ADB), and non-system apps with sensitive spyware permission combinations.
   - Provides one-tap links directly to the corresponding Android Settings page or Uninstall dialog.

3. **Real-Time Installed App Scanner (`PackageInstallReceiver` + `InstalledAppScanner`)**
   - Automatically scans every newly installed or updated app (`ACTION_PACKAGE_ADDED` / `ACTION_PACKAGE_REPLACED`) for embedded phishing URLs in manifest metadata, bank/MFS brand impersonation, hidden launcher-less apps with sensitive permissions, and sideloaded trojan permission clusters.
   - **Android OS Constraint:** Standard non-root Android apps cannot silently uninstall other apps in the background. When a risky app is detected, SafeGuard BD posts a high-priority notification with an **Uninstall App** action and opens Android's official Uninstall confirmation dialog (`Intent.ACTION_DELETE`) inside the app.

4. **URL Scanner & Precedence Rules (`UrlPhishingScanner` + `DomainThreatEngine`)**
   - Confirmed global threats always take precedence over user whitelist entries.
   - Unknown domains are never automatically classified as malicious.

## Storage & Permissions

- All data is stored locally in Room (`safeguard_security.db`) with `android:allowBackup="false"`.
- Declared permissions: `INTERNET`, `RECEIVE_SMS`, `READ_SMS`, `POST_NOTIFICATIONS`, `QUERY_ALL_PACKAGES`, `REQUEST_DELETE_PACKAGES`.
- If distributing on Google Play, `RECEIVE_SMS`, `READ_SMS`, and `QUERY_ALL_PACKAGES` require Google Play's Permissions Declaration Form.
