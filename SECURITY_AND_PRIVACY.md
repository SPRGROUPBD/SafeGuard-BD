# SafeGuard BD — Security & Privacy Architecture (No-VPN Edition)

SafeGuard BD operates **without any VPN**, ensuring normal browsing and URLs are never redirected or interfered with.

## Core Modules

1. **On-Device SMS Phishing & Spam Guard (`SmsPhishingReceiver` + `SmsInboxScanner` + `SmsPhishingAnalyzer`)**
   - Automatically scans incoming SMS messages locally for phishing URLs, APK download drops, OTP/PIN theft lures, spam/lottery/crypto/betting promos, and Bangladesh banking/MFS scams (English, Bengali, and Banglish).
   - Supports user-managed **SMS Sender Blacklist & Whitelist** rules (`sender_rules` table). Confirmed malicious phishing URLs always override sender whitelist entries so users stay protected.
   - Benign SMS messages are never saved or uploaded.

2. **Phone Surveillance / Nojordari Check (`SpywareDetector`)**
   - Audits real Android OS APIs: active Device Administrators, active Accessibility Services, active Notification Listeners (OTP readers), USB Debugging (ADB), and non-system apps with sensitive spyware permission combinations.
   - Provides one-tap links directly to the corresponding Android Settings page or Uninstall dialog.

3. **Real-Time Installed App Scanner (`PackageInstallReceiver` + `InstalledAppScanner`)**
   - Automatically scans every newly installed or updated app (`ACTION_PACKAGE_ADDED` / `ACTION_PACKAGE_REPLACED`) for embedded phishing URLs in manifest metadata, bank/MFS/messaging brand impersonation, installer source attribution (Google Play, Galaxy Store, Chrome, Telegram, WhatsApp, manual APK), exported component counts, legacy `targetSdk`, `allowsBackup`, and sideloaded trojan permission clusters.
   - **Android OS Constraint:** Standard non-root Android apps cannot silently uninstall other apps in the background. When a risky app is detected, SafeGuard BD posts a high-priority notification with an **Uninstall App** action and opens Android's official Uninstall confirmation dialog (`Intent.ACTION_DELETE`) inside the app.

4. **URL Scanner, Offline Threat DB & Pluggable Cloud Feed (`UrlPhishingScanner` + `DomainThreatEngine` + `ThreatFeedProvider`)**
   - Upgraded offline baseline threat database with lookalike/leetspeak detection (`0→o, 1→l, 3→e, 4→a, 5→s, 7→t`), disposable free-host checks, shorteners, and high-abuse TLDs.
   - Confirmed global threats always take precedence over user whitelist entries. Unknown domains are never automatically classified as malicious.
   - **Firebase-free Cloud Update:** `HttpJsonThreatFeedProvider` lets users or organizations plug in any HTTPS JSON threat intelligence feed (2 MB max, HTTPS-only, strict domain normalization).

5. **Device Compatibility (`OemCompatibilityHelper`)**
   - Detects Xiaomi (MIUI/HyperOS), OPPO (ColorOS), Vivo (Funtouch/OriginOS), Realme (Realme UI), and Samsung (One UI), checks battery-optimization status, and offers direct links to Autostart / Battery settings.

## Storage & Permissions

- All data is stored locally in Room (`safeguard_security.db`) with `android:allowBackup="false"`.
- Declared permissions: `INTERNET`, `RECEIVE_SMS`, `READ_SMS`, `POST_NOTIFICATIONS`, `QUERY_ALL_PACKAGES`, `REQUEST_DELETE_PACKAGES`.
- Prominent in-app SMS disclosure is shown before requesting `RECEIVE_SMS`/`READ_SMS`.
- See `GOOGLE_PLAY_COMPLIANCE.md` for Play Console permission declarations, Data Safety answers, and the real-device testing matrix.
