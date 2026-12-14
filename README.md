# NetGuard · نتغارد

**English** · [العربية](#العربية)

Local-first, bilingual (Arabic/English) Android utility for understanding and defending **your own Wi-Fi network**. NetGuard combines bounded LAN discovery, TCP port auditing, router and Wi-Fi checks, DNS/TLS/internet health checks, a local DNS-only VPN filter, background new-device alerts, scan comparison, and user-initiated reports.

> **Use only on networks and routers you own or have explicit permission to test.** NetGuard does not exploit services, inject/spoof packets, deauthenticate clients, intercept other devices’ application traffic, crack passwords, or run external password wordlists.
>
> **Verification status:** this checkout has received static source, localization, channel, asset/XML, and in-memory SQLite statement checks. It has **not** been compiled, analyzed by the Flutter/Dart analyzer, or tested on hardware in the authoring environment. Complete the build and physical-device checklist below before treating a build as production-ready.

## Features

- **Arabic-first RTL and English UI**, light/dark/system themes, button-driven onboarding, explicit consent, and plain-language remediation for every finding.
- **Five-tab shell:** Overview, Devices, History, Protection, and Settings. Router, Wi-Fi, DNS/integrity, port details, comparison, and privacy screens open from those tabs.
- **Provisional security score:** separate device, router, Wi-Fi, and DNS evidence groups; inconclusive/unavailable checks do not deduct points, and risky-port deductions are capped.
- **Bounded device discovery:** standard Wi-Fi-bound TCP probes, conditional ICMP reachability, Android NSD/mDNS, SSDP, offline OUI/vendor enrichment, custom names, trust marks, and persistent baselines. Alerts are generated only for new untrusted devices after a completed baseline.
- **TCP port scanner:** Quick 100, Standard 1000, or an explicit custom range; live progress, cancellation, bounded banners/TLS probes, service/version identification, and remediation. Optional NVD lookup is off by default; a tiny exact-match offline CVE fallback is bundled.
- **Router audit:** HTTP administration, Telnet/FTP/SSH exposure, SSDP/UPnP, and conservative firmware/update hints. A separately confirmed, gateway-only factory-default check tries at most 10 bundled pairs, at least 2 seconds apart, and never emits or stores a matching password.
- **Wi-Fi audit:** connected encryption, WPS indicators, weak nearby security, channel/band congestion, and same-SSID/BSSID evil-twin hints. Android scan throttling and cached results are disclosed.
- **DNS and internet audit (6 stages, 7 result cards):** system/DoH comparison, VPN DNS leak posture, certificate-chain pin inspection, captive portal, HTTPS latency, request-loss estimate, and a bounded maximum-5 MB Cloudflare download test.
- **Local DNS-only protection:** Android `VpnService` terminates UDP and TCP DNS at `10.8.0.1`, forwards permitted queries with HTTPS POST DNS-over-HTTPS, and applies suffix rules to A/AAAA/other DNS types alike. Cloudflare, Google, Quad9, and custom HTTPS DoH endpoints are supported. Allowlist rules always win.
- **Filter sources and durable logs:** compact offline starter list, custom allow/block rules, optional user-enabled HTTPS blocklists, counters, and recent blocked-domain logs. A bounded persistent outbox + SQLite batch receipts prevents loss during ordinary restarts and deduplicates retries.
- **Background monitoring:** native AndroidX WorkManager unique periodic work (15-minute platform minimum, unmetered network and battery-not-low constraints), shared with the foreground scan lock.
- **History and export:** completed-scan filtering, compatible device/port comparisons with conservative closed-port detection, full UTF-8 bilingual JSON, and portable English PDF sharing through Android’s share sheet.
- **No code generation required:** checked-in Drift `QueryExecutor` DAO and SQLite schema (currently `user_version = 3`), with serialized zone-aware transactions and cross-process busy timeouts.

## Project layout

```text
lib/
  main.dart, app.dart              Initialization, native sync, localization, lifecycle
  core/
    db/                            Checked-in SQLite schema and serialized DAO
    l10n/                          Arabic/English strings and bilingual finding catalog
    models/                        Channel DTOs and persisted models
    settings/ theme/ utils/ widgets/
  services/                        MethodChannel clients, permissions, OUI/CVE/lists/reports
  features/
    onboarding/ shell/ dashboard/ devices/ ports/ router/ wifi/ dns/
    protection/ history/ settings/
android/app/src/main/kotlin/com/netguard/app/
  MainActivity.kt                  Plugin registration
  NetworkSafety.kt                 Native consent, Wi-Fi, subnet, gateway and VPN boundary
  NetworkScanner.kt                Bounded discovery and TCP port workers
  SsdpMdnsDiscovery.kt             Wi-Fi-bound SSDP and Android NSD
  RouterSecurityAuditor.kt         Bounded router HTTP and default-credential checks
  InternetAuditor.kt               DNS, certificate, captive-portal and health checks
  DnsProtocol.kt, DohClient.kt     Bounded DNS wire codec and HTTPS DoH client
  DnsVpnService.kt                 DNS-only TUN, UDP/TCP DNS, cache and durable outbox
  DeviceMonitorWorker.kt           Periodic native baseline monitor
  *Plugin.kt                       Flutter channels and native operation lifecycle
assets/data/                       OUI, 10 default pairs, starter DNS list, cert pins, offline CVEs
```

Platform channels:

| Channel | Purpose |
| --- | --- |
| `netguard/scanner`, `netguard/scan_events` | Device, port, router, credential, DNS audits and WorkManager |
| `netguard/wifi`, `netguard/wifi_events` | Wi-Fi metadata and nearby AP audit |
| `netguard/protection`, `netguard/protection_events` | VPN consent/lifecycle, filter configuration, counters and acknowledged blocked batches |

## Requirements and setup

### Prerequisites

- A **physical Android device** running Android 8.0 (API 26) or newer; API 34 is required to verify Android 14 foreground-service behavior. An emulator is not representative of real Wi-Fi permissions, routing, multicast, or VPN behavior.
- Flutter **3.27–3.29** (**3.29.3 recommended**, with its bundled Dart SDK), JDK **17**, Android SDK Platform **35** (`compileSdk 35`; `targetSdk 34`, `minSdk 26`), and the NDK version selected by Flutter (`flutter.ndkVersion`; 26.1.10909125 for 3.29.3). Flutter **3.50+** requires a separate migration to its newer Gradle/AGP/Kotlin minimums and is intentionally excluded by `pubspec.yaml` until that migration is complete.
- Android toolchain pinned by this project: **AGP 8.6.1, Kotlin 1.9.24, Gradle 8.7**, Java/Kotlin target 17, core library desugaring.

Check the host toolchain:

```bash
flutter doctor -v
flutter --version
java -version
```

### Install and run

```bash
flutter pub get
flutter run
```

`sqlite3_flutter_libs` is intentionally a direct dependency even though Dart code does not import it: it bundles the modern SQLite native library used by Drift on older Android releases.

**Gradle wrapper note:** generated `android/gradlew`, `android/gradlew.bat`, and `gradle-wrapper.jar` are intentionally absent/ignored in this checkout; only the pinned `gradle-wrapper.properties` is checked in. If your Flutter tool does not regenerate them, create them in a throwaway project and copy **only** those wrapper files—do not run `flutter create .` over this repository’s native sources:

```bash
flutter create --platforms=android /tmp/netguard_wrapper_seed
cp /tmp/netguard_wrapper_seed/android/gradlew android/gradlew
cp /tmp/netguard_wrapper_seed/android/gradlew.bat android/gradlew.bat
cp /tmp/netguard_wrapper_seed/android/gradle/wrapper/gradle-wrapper.jar \
  android/gradle/wrapper/gradle-wrapper.jar
chmod +x android/gradlew
```

Confirm `distributionUrl` still names Gradle 8.7, then run the normal Flutter commands. Before release work, also run `flutter analyze`, add/execute automated tests, and build both debug and release APKs.

### Release signing — required before distribution

`android/app/build.gradle` deliberately retains the Flutter template’s **debug signing placeholder** and disables minification. **Do not distribute that release APK.** Configure a private upload/release keystore outside Git (for example via ignored `android/key.properties` and a `signingConfigs.release` block), verify the resulting APK/AAB certificate, enable and test shrinking/obfuscation as appropriate, and keep keystore passwords in local secret storage—not in source or chat. `*.jks`, `*.keystore`, `*.p12`, `*.pem`, and `android/key.properties` are gitignored.

### Local environment files and secrets

`.gitignore` itself is intentionally tracked so every checkout receives the same protections. NetGuard currently requires **no `.env` file or private API keys**. Local `.env`, `.env.*`, `*.env`, and `.envrc` files are ignored; only placeholder templates such as `.env.example` may be committed. Ignoring a file protects Git history, not an APK: never bundle private server credentials into Flutter assets or client code, because anything shipped inside an APK can be extracted.

## Permissions and user controls

| Permission / consent | Why it is needed |
| --- | --- |
| Explicit in-app ownership consent | Checked again by Kotlin before scans or protection; revoking app data locks native operations too. |
| Precise Location + Location services on | Android requires these across supported API levels for SSID/BSSID and nearby scan metadata. NetGuard never reads GPS coordinates. Approximate Location is routed to a settings-capable explanation. |
| Nearby Wi-Fi devices (API 33+) | Required for nearby Wi-Fi scan access on Android 13+. |
| Network/Wi-Fi state + multicast change | Selects the actual Wi-Fi `Network`, binds local sockets, and enables SSDP/mDNS discovery. |
| Notifications (API 33+) | Used for new-device alerts and the ongoing local-VPN notification. NetGuard refuses VPN startup when this required visibility permission is declined. |
| Android VPN approval | Creates only the on-device DNS tunnel. Other VPNs are rejected because Android permits one VPN at a time. |
| Foreground service + `systemExempted` type | Keeps the user-approved DNS filter alive on Android 14; must be verified on physical API 34 devices. |

Background monitoring, online NVD lookups, and the bundled remote blocklist source are **off by default**. Language, theme, scan concurrency (10–100 in UI; native hard clamp 1–100), socket timeout (500–3000 ms in UI; native clamp 250–5000 ms), DoH provider, filter sources, notifications, and local-data erasure are user-controlled.

## Safety and resource boundaries

- Only numeric **RFC1918 IPv4** targets on the currently connected private Wi-Fi are accepted. Public IPs, hostnames as scan targets, mobile-only operation, other VPNs, and targets outside the bounded subnet are rejected natively.
- Reported Wi-Fi prefixes must be `/8`–`/30`. Sweeps never exceed the phone’s effective `/24`–`/30` (at most 254 local addresses). The genuine gateway obtained from Android route/DHCP data may also be checked on a valid broader subnet; NetGuard **never guesses `.1`**.
- Local discovery/port/audit sockets bind to Android’s Wi-Fi `Network`. While NetGuard’s own DNS VPN is active, system reachability is used only when both runtime service state and persisted ownership state agree.
- Router credential checks require a second explicit confirmation, run only against the genuine gateway, use only the 10 bundled pairs, enforce ≥2 seconds between attempt starts, and redact matching passwords. Timeouts, unsupported forms, rotating session cookies, and ambiguous responses remain **inconclusive**, never a clean pass.
- Protection routes only `10.8.0.1/32`, assigns `10.8.0.2/32`, excludes NetGuard itself to avoid recursive DoH, and binds the tunnel to the current Wi-Fi network. Protection stops if that Wi-Fi is lost rather than silently falling back to cellular.
- Filtering caps: **100,000** blocked domains (custom + starter rules prioritized) and **10,000** allow rules. Each remote list is HTTPS-only, rejects redirects/embedded credentials, and is bounded to **20 s**, **5 MB**, and **100,000** domains.
- Blocked-log durability: at most **2,000 queued domains**, **250 entries/batch**, **2,000 SQLite log rows**, and **500 batch receipts**. Excess queued domain evidence is dropped under sustained floods; the live counter may therefore exceed detailed retained rows.
- DNS proxy bounds: 32 pre-acquired upstream permits, a 2 MiB byte-accounted cache, EDNS UDP payloads clamped to 1,452 bytes with standards-compliant truncation, 1,400-byte TCP payload segments, 800 ms retransmission/5 retries, 65,537-byte receive frames, 512 flows, 15 s half-open/120 s idle expiry, and 256 segments/256 KiB unacknowledged per flow.
- Platform HTTP clients deny cleartext. Bounded native raw sockets still permit explicit HTTP checks only to the validated gateway and fixed Android captive-portal endpoint; network-security XML cannot express RFC1918 CIDR ranges.

## Privacy and intentional external connections

There is **no account, analytics SDK, advertising SDK, crash-reporting pipeline, or NetGuard backend**. SQLite stores scan snapshots, device labels/trust, alerts, checks, ports, blocklist copies, CVE cache, and blocked-domain receipts/logs. SharedPreferences/native private files hold settings, consent, filter configuration, and the bounded outbox. Android cloud backup/device transfer are disabled and all backup domains are explicitly excluded. “Clear all data” waits for native work to drain before erasing local state.

Local IPs, MAC/BSSID values, SSIDs, raw banners, trust labels, and reports are not uploaded by NetGuard. Reports leave the device only when you invoke the Android share sheet. The following intentional connections can expose the normal public source IP and standard TLS/DNS metadata to the contacted operator:

1. **DoH:** selected Cloudflare, Google, Quad9, or custom HTTPS provider during protection and DNS comparison.
2. **DNS/TLS/health checks:** known comparison/pin hosts (`example.com`, `cloudflare.com`, `www.google.com`, `www.microsoft.com`), fixed Google connectivity endpoints, and `speed.cloudflare.com` (requested/maximum 5,000,000 bytes).
3. **Optional blocklists:** only enabled user-selected HTTPS publisher URLs; the included StevenBlack source starts disabled.
4. **Optional NVD:** only a validated product name and version are sent to `services.nvd.nist.gov`; IPs, MACs, SSIDs, and raw banners are never used in the query.
5. **Browser/share actions:** firmware/support links and exports open only after an explicit tap.

## Known limitations

- **Android/IPv4 only:** LAN TCP discovery does not audit IPv6 neighbors or perform general UDP service scanning. Devices blocking TCP, ICMP, mDNS, and SSDP can be missed.
- **Android MAC privacy:** Android 10+ prohibits reading neighbor MACs from `/proc/net/arp`. NetGuard does not attempt to bypass that restriction. Only an exposed gateway Wi-Fi BSSID is treated as gateway hardware evidence; randomized/locally administered OUI addresses remain `Unknown`.
- **Heuristics, not proof:** evil-twin hints, device/vendor/type guesses, public-CDN DNS differences, firmware hints, and TLS pin mismatches require human review. Public CDN address rotation alone is not a hard hijack failure. Bundled OUI, certificate pins, and the deliberately tiny offline CVE set can age; an NVD keyword match does not prove exploitability.
- **Router diversity:** proprietary/JavaScript login flows, self-signed HTTPS, and unusual responses may be unsupported or inconclusive. Test credentials only on a spare/owned router because lockout policies vary.
- **Health measurements:** “packet loss” is an estimate from five fixed HTTPS requests, not ICMP loss; latency and single-endpoint download speed are approximate. If every probe fails, the check is inconclusive rather than proof of 100% network loss.
- **Wi-Fi scanning:** OEM/Android throttling can return cached nearby APs; BSSID/SSID hiding, enterprise APs, and client isolation affect results.
- **DNS VPN scope:** this is not a full-tunnel firewall, per-app internet blocker, or traffic inspector. Apps using their own DoH/encrypted DNS or hardcoded non-system resolvers can bypass system DNS. Per-app hardcoded DNS cannot be proven leak-free without an external canary; NetGuard reports that limitation. Protection is Wi-Fi-bound and does not provide cellular fallback or Android always-on/lockdown VPN management.
- **Background timing:** 15 minutes is WorkManager’s minimum period, not an exact timer. OEM battery policies, permissions, network state, and foreground scan ownership can delay or skip a run.
- **PDF Arabic text:** no Arabic-capable TTF or complex Arabic shaping/BiDi pipeline is bundled. PDF reports intentionally use portable English labels and replace unsupported non-Latin characters; Arabic SSIDs/hostnames may appear as `?`. **Export JSON for complete UTF-8 data and bilingual Arabic/English guidance.** To make Arabic PDFs production-ready, bundle a licensed Arabic TTF and add verified RTL shaping/BiDi rendering rather than only swapping the font.

## Physical-device verification checklist

Use an isolated test AP/router that you own. Do not run default-credential attempts against a production router without a recovery plan.

1. **Build baseline:** restore wrapper files if needed; run `flutter pub get`, `flutter analyze`, automated tests, and debug/release builds on supported Flutter 3.27–3.29 with JDK 17/SDK 35. Inspect the merged release manifest and signing certificate.
2. **Consent gate:** before consent, verify scans/VPN are locked. Accept onboarding, then clear/revoke consent and verify native calls still refuse unauthorized operation. Rapid double taps must not create duplicate scans or VPN requests.
3. **Permissions (API 26–34):** test precise granted, approximate, denied/permanently denied, Location services off, Nearby Wi-Fi denied on API 33+, and notifications denied/granted. Confirm settings recovery and no crash when returning to the app.
4. **Network boundary:** verify mobile-only, no Wi-Fi, public/foreign IPv4, hostname targets, and another active VPN are rejected. On a controlled `/16` or broader LAN, confirm at most the phone’s `/24` plus the real route/DHCP gateway is contacted and `.1` is never guessed. Test cancellation during TCP, SSDP/NSD, and reverse-DNS stages.
5. **Devices and baselines:** first completed scan creates no false “new device” alert; a later unknown untrusted client creates one local alert; trust/name/OUI enrichment persists. Delete history and remove Wi-Fi metadata permission to confirm an unambiguous known network is still resolved without merging two routers that share `192.168.1.1/24`.
6. **Ports and CVEs:** run Quick/Standard/custom scans, verify progress/cancel/partial history and completed-scan comparison. Confirm a closed port is reported only if retested. Check NVD-off mode, exact offline fallback, sanitized online queries, timeout/error states, and cached results.
7. **Router audit:** check HTTP→HTTPS redirect handling, self-signed/unsupported login behavior, UPnP, and open/closed management ports. On a spare router, test a known bundled default pair and complete rejection. Verify ≥2 s spacing, no lockout, no matched password in UI/logcat/SQLite/JSON/PDF, and inconclusive results for rotating cookies or ambiguous responses.
8. **Wi-Fi audit:** exercise WPA2/WPA3/open/WPS fixtures, crowded channels, duplicate SSIDs, scan throttling, and SSID-unavailable mode. Confirm uncertain results display **Inconclusive / غير حاسم**, not a green pass.
9. **DNS/internet audit:** run with protection off and on, under normal internet, offline, and a controlled captive portal. Confirm CDN answer rotation is only a hint, sinkhole/private DNS fails, all-failed latency/loss is inconclusive, certificate-validation failures and pin mismatches are distinguished, and download usage never exceeds 5 MB.
10. **Android 14 VPN/FGS (API 34 physical hardware):** approve VPN with notifications granted and verify startup produces no `SecurityException`, `ForegroundServiceStartNotAllowedException`, or invalid `systemExempted` error. Confirm the persistent notification opens NetGuard and its **Stop** action tears down the tunnel. Test user revocation from Android VPN settings, process death/service recreation, activity recreation, rapid toggle/config updates, and startup failure cleanup.
11. **DNS wire and filtering tests:** with protection active, verify `malware.test`, `phishing.test`, and `blocked-tracker.test` return NXDOMAIN; subdomains of custom rules are blocked; an allow rule overrides every list; permitted A/AAAA/TXT answers work; and the selected custom DoH upstream is actually used. Using a controlled large TXT/DoH fixture, verify an answer above the advertised UDP size sets `TC=1`, `+tcp` retries succeed across multiple 1,400-byte segments, EDNS/DNSSEC variants do not share cache entries, mismatched/oversized upstream responses and SERVFAIL are not cached, and query floods remain within the stated bounds.
12. **VPN routing and outbox:** verify NetGuard’s excluded DoH traffic stays on the bound Wi-Fi; disable Wi-Fi with cellular available and confirm protection stops rather than failing over. Block domains while Flutter is backgrounded/detached, then reopen and verify batches drain once, survive process restart, deduplicate by `batchId` after forced retry, and recover after simulated SQLite lock contention.
13. **Background monitoring:** enable monitoring and alerts, then use WorkManager diagnostics to verify the unique unmetered/battery-constrained schedule, foreground/background mutual exclusion, reboot rescheduling provided by WorkManager, cancellation on disable, and behavior under OEM battery restrictions.
14. **History/export/UX:** compare only compatible completed scans; open/delete/export records; verify active scans cannot be deleted and killed scans reload as interrupted. Validate JSON Arabic text and PDF’s documented English/ASCII behavior. Check Arabic RTL and English LTR, large font scales, narrow screens, dark/light themes, empty/loading/error states, and share-sheet cancellation.
15. **Clear all data:** try during an active scan (must refuse), during a background worker run (must wait/fail safely without partially erasing consent first), and while VPN is stopping. Confirm native consent/config/outbox, notifications, preferences, and every SQLite table are cleared and onboarding returns cleanly.

---

<a id="العربية"></a>

## العربية · نتغارد

**نتغارد** تطبيق أندرويد ثنائي اللغة (العربية أولاً مع دعم RTL والإنجليزية) يعمل محلياً لفهم وحماية **شبكة الواي فاي التي تملكها أو لديك إذن صريح بفحصها**. يجمع اكتشاف الأجهزة ضمن حدود ضيقة، وفحص منافذ TCP، وفحوصات الراوتر والواي فاي، وسلامة DNS وشهادات TLS وصحة الاتصال، ومرشح DNS محلياً عبر VPN، وتنبيهات الأجهزة الجديدة، ومقارنة الفحوصات، وتقارير يشاركها المستخدم بنفسه.

> **تنبيه:** لا تستخدم التطبيق إلا على شبكة وأجهزة تملكها أو مصرّح لك باختبارها. لا ينفذ نتغارد استغلالاً أو انتحال/حقن حزم أو فصل أجهزة أو اعتراض بيانات التطبيقات أو كسر كلمات مرور أو قوائم تخمين خارجية.
>
> **حالة التحقق:** أُجريت فحوصات ساكنة للمصدر والترجمة والقنوات والأصول وXML وجمل SQLite في الذاكرة. لم يُترجم المشروع ولم يُشغّل محلل Flutter/Dart ولم يُختبر على جهاز حقيقي في بيئة الإعداد؛ يجب تنفيذ قائمة البناء والأجهزة أدناه قبل الاعتماد عليه للإنتاج.

### المزايا الرئيسية

- واجهة عربية RTL وإنجليزية، وضع فاتح/داكن/النظام، وإعداد تدريجي بأزرار مع موافقة صريحة وإرشادات إصلاح مفهومة لكل نتيجة.
- خمسة أقسام رئيسية: **نظرة عامة، الأجهزة، السجل، الحماية، الإعدادات**، ومنها تفتح صفحات الراوتر والواي فاي وDNS والمنافذ والمقارنة والخصوصية.
- درجة أمان أولية من أربع مجموعات أدلة؛ النتائج غير الحاسمة أو المتعذرة لا تخصم نقاطاً، وخصم المنافذ الحساسة محدود.
- اكتشاف الأجهزة عبر TCP المرتبط بالواي فاي وICMP عند سلامة المسار وNSD/mDNS وSSDP، مع جدول OUI محلي وأسماء مخصصة وعلامات ثقة وخط أساس وتنبيهات للأجهزة الجديدة غير الموثوقة فقط بعد اكتمال خط الأساس.
- منافذ سريعة (100) أو قياسية (1000) أو نطاق مخصص، مع تقدم وإلغاء ولافتات محدودة واستعلام NVD اختياري متوقف افتراضياً وقائمة CVE محلية صغيرة للتطابق الدقيق.
- فحص الراوتر: إدارة HTTP ومنافذ Telnet/FTP/SSH وUPnP وتلميحات النظام الثابت. اختبار المصنع الافتراضي منفصل التأكيد، للبوابة فقط، بحد أقصى 10 أزواج مضمّنة وفاصل ثانيتين على الأقل، ولا يحفظ كلمة المرور المطابقة أبداً.
- فحص الواي فاي: التشفير وWPS والشبكات الضعيفة القريبة وازدحام القنوات وتلميحات الشبكة المزدوجة، مع توضيح نتائج أندرويد المخزنة بسبب تقييد المسح.
- فحص DNS والإنترنت في 6 مراحل و7 بطاقات: مقارنة DNS، وضع تسرب VPN، بصمات الشهادات، البوابة المقيدة، استجابة HTTPS، تقدير فقد الطلبات، وسرعة تنزيل بحد أقصى 5MB.
- حماية DNS محلية فقط عبر `VpnService`: تنهي UDP وTCP DNS على `10.8.0.1` وترسل المسموح عبر DoH/HTTPS، وتدعم Cloudflare وGoogle وQuad9 وخادماً مخصصاً. قواعد السماح تتغلب دائماً وتطبق القواعد على النطاقات الفرعية.
- قائمة بداية محلية وقواعد مخصصة وقوائم HTTPS اختيارية وعدّاد وسجل محظورات متين بمعرفات دفعات تمنع التكرار.
- مراقبة خلفية عبر AndroidX WorkManager كل 15 دقيقة على الأقل وفق شروط الشبكة غير المحدودة والبطارية، مع قفل مشترك يمنع تعارض الفحص الأمامي والخلفي.
- سجل ومقارنة للفحوصات المكتملة المتوافقة، وتصدير JSON كامل UTF-8 ثنائي اللغة وPDF إنجليزي محمول عبر مشاركة أندرويد. قاعدة Drift/SQLite وDAO مضمّنة ولا تحتاج `build_runner`، بإصدار مخطط 3 ومعاملات تسلسلية ومهلة انشغال بين العمليات.

### المتطلبات والتشغيل

- هاتف أندرويد حقيقي بنظام **8.0 / API 26** أو أحدث، وجهاز **API 34** لاختبار خدمة المقدمة في أندرويد 14. المحاكي لا يمثل أذونات وتوجيه و multicast وVPN الحقيقية.
- **Flutter 3.27–3.29 (يُنصح بـ3.29.3 مع Dart المضمّن) وJDK 17 وAndroid SDK 35** (`compileSdk 35` مع بقاء `targetSdk 34` و`minSdk 26`) وإصدار NDK الذي يحدده Flutter (وهو 26.1.10909125 لإصدار 3.29.3). يتطلب **Flutter 3.50+** ترحيلاً مستقلاً لإصدارات Gradle/AGP/Kotlin الجديدة، ولذلك يمنعه قيد `pubspec.yaml` حتى اكتمال الترحيل.
- **AGP 8.6.1 وKotlin 1.9.24 وGradle 8.7** وهدف Java/Kotlin 17 مع desugaring.

```bash
flutter doctor -v
flutter pub get
flutter run
```

حزمة `sqlite3_flutter_libs` تبعية مباشرة مقصودة لتضمين SQLite حديث لـDrift على إصدارات أندرويد القديمة رغم عدم استيرادها في Dart.

**ملفات Gradle wrapper:** ملفات `gradlew` و`gradlew.bat` و`gradle-wrapper.jar` غير مضمّنة/مهملة في هذا المستودع، بينما إصدار Gradle مثبت في `gradle-wrapper.properties`. إن لم يولدها Flutter تلقائياً، أنشئها في مشروع مؤقت وانسخ تلك الملفات فقط، ولا تشغّل `flutter create .` فوق المصادر الحالية:

```bash
flutter create --platforms=android /tmp/netguard_wrapper_seed
cp /tmp/netguard_wrapper_seed/android/gradlew* android/
cp /tmp/netguard_wrapper_seed/android/gradle/wrapper/gradle-wrapper.jar \
  android/gradle/wrapper/gradle-wrapper.jar
chmod +x android/gradlew
```

تأكد أن `distributionUrl` يبقى على Gradle 8.7، ثم شغّل `flutter analyze` والاختبارات الآلية وبنيات debug وrelease قبل الإصدار.

**توقيع الإصدار:** يحتفظ `build.gradle` عمداً بتوقيع debug المؤقت ويعطّل التصغير. **لا توزع APK الموقع بتوقيع debug.** أنشئ مخزن مفاتيح خاصاً خارج Git وإعداد `signingConfigs.release` (مثلاً عبر `android/key.properties` المتجاهل)، وتحقق من شهادة APK/AAB النهائية واحفظ الأسرار محلياً بعيداً عن المصدر والمحادثة. أنماط ملفات المفاتيح مضافة إلى `.gitignore`.

**ملفات البيئة والأسرار:** يُرفع `.gitignore` عمداً ليصل إلى كل نسخة من المشروع، بينما يبقى `.env` محلياً. لا يحتاج نتغارد حالياً أي ملف `.env` أو مفاتيح API سرية. القواعد تتجاهل `.env` و`.env.*` و`*.env` و`.envrc`، وتسمح فقط بقوالب أمثلة خالية من الأسرار مثل `.env.example`. وتذكّر أن منع الملف من Git لا يحميه داخل APK؛ لا تضمّن أسرار خوادم خاصة في أصول Flutter أو كود العميل لأن كل ما داخل APK قابل للاستخراج.

### الأذونات والخصوصية

- **الموافقة داخل التطبيق** يفرضها Kotlin مجدداً قبل الفحص والحماية.
- **الموقع الدقيق وتشغيل خدمات الموقع** يطلبهما أندرويد لبيانات SSID/BSSID والمسح القريب على الإصدارات المدعومة؛ لا يقرأ التطبيق GPS، ويشرح طريق الإعدادات عند اختيار الموقع التقريبي أو الرفض.
- **أجهزة الواي فاي القريبة** على أندرويد 13+، وحالة الشبكة/الواي فاي و multicast للاكتشاف المحلي.
- **الإشعارات** للتنبيهات وحالة VPN الدائمة؛ يرفض التطبيق بدء الحماية على أندرويد 13+ إذا رُفضت.
- **موافقة VPN وخدمة مقدمة `systemExempted`** لتشغيل نفق DNS المحلي فقط؛ يجب اختبارها على API 34 حقيقي.

لا توجد حسابات أو إعلانات أو تحليلات أو تقارير أعطال أو خادم خاص بنتغارد. تُحفظ البيانات في SQLite وSharedPreferences/ملفات خاصة، والنسخ الاحتياطي ونقل الجهاز معطلان مع استبعاد جميع نطاقات النسخ. تنتظر عملية «مسح جميع البيانات» توقف العمل الأصلي قبل الحذف. المراقبة الخلفية وNVD ومصدر القائمة البعيد المضمّن **متوقفة افتراضياً**.

الاتصالات الخارجية المقصودة فقط هي: مزود DoH المختار؛ نطاقات مقارنة DNS/بصمات الشهادات الثابتة ونقاط فحص اتصال Google و`speed.cloudflare.com` بحد 5MB؛ روابط قوائم HTTPS التي يفعّلها المستخدم؛ واسم المنتج والإصدار المنقّيين فقط إلى NVD عند تفعيله. لا تُرسل عناوين LAN أو MAC أو SSID أو لافتات خام أو تقارير. يرى المشغل الخارجي عنوان IP العام وبيانات الاتصال المعتادة، ولا يغادر التقرير الهاتف إلا بمشاركة صريحة. ترفض برمجيات HTTP العامة النص غير المشفر، ويقتصر HTTP على مقابس أصلية محدودة للبوابة الموثقة ونقطة البوابة المقيدة الثابتة في أندرويد.

### حدود الأمان والموارد

- يقبل النظام الأصلي عناوين **RFC1918 IPv4 رقمية فقط** ضمن الواي فاي الخاص الحالي، ويرفض العناوين العامة والخارجة عن النطاق وبيانات الجوال وVPN الآخر. الأقنعة المقبولة `/8`–`/30`، والمسح لا يتجاوز `/24`–`/30` (254 عنواناً كحد أقصى) مع السماح للبوابة الحقيقية المأخوذة من route/DHCP على شبكة أوسع، **دون تخمين `.1`**.
- اختبار كلمات المصنع للبوابة فقط، 10 أزواج، ثانيتان بين المحاولات، وإخفاء كلمة المرور. أي استجابة غامضة أو Cookies متغيرة أو تعذر نقل تبقى **غير حاسمة** وليست نجاحاً أمنياً.
- الحماية توجه `10.8.0.1/32` فقط وتستبعد التطبيق لمنع الدوران وترتبط بالواي فاي الحالي؛ تتوقف عند فقده ولا تنتقل سراً إلى بيانات الجوال.
- حدود التصفية: **100,000** نطاق حظر (مع أولوية القواعد المخصصة والبداية) و**10,000** سماح. كل قائمة بعيدة HTTPS بلا تحويلات وبحد **20 ثانية و5MB و100,000 نطاق**.
- حدود السجل: 2,000 نطاق في صندوق الصمود، 250/دفعة، 2,000 صف سجل، 500 إيصال؛ وقد يتجاوز العدّاد التفاصيل المحفوظة أثناء فيض مستمر.
- حدود DNS: 32 طلب DoH مكتسباً قبل إنشاء coroutine، ذاكرة 2MiB بالحجم، UDP حتى 1,452 بايت مع `TC`، مقاطع TCP بـ1,400 بايت، إعادة إرسال 800ms بخمس محاولات، 512 تدفقاً، و256 مقطعاً/256KiB غير مؤكد لكل تدفق.

### القيود المعروفة

- أندرويد وIPv4 فقط؛ لا يفحص جيران IPv6 أو خدمات UDP العامة، وقد يفوت جهازاً يحجب TCP وICMP وmDNS وSSDP معاً.
- يمنع أندرويد 10+ قراءة MAC للجيران من `/proc/net/arp` ولا يتجاوز نتغارد ذلك. BSSID البوابة المكشوف فقط دليل عتاد للبوابة، وتبقى عناوين OUI العشوائية `Unknown`.
- التخمينات والتلميحات (الشبكة المزدوجة، الشركة/النوع، اختلاف CDN، النظام الثابت، بصمة الشهادة) ليست إثبات هجوم. اختلاف عناوين CDN وحده ليس فشل hijack قاطعاً، وقد تتقادم أصول OUI والبصمات وCVE الصغيرة.
- تختلف واجهات الراوتر؛ تدفقات JavaScript وHTTPS بشهادة ذاتية قد تكون غير مدعومة أو غير حاسمة. اختبر كلمات المصنع على راوتر احتياطي مع خطة استعادة بسبب سياسات القفل.
- «فقد الحزم» تقدير من خمس طلبات HTTPS وليس ICMP، والسرعة من نقطة واحدة تقريبية. فشل جميع المحاولات يظهر غير حاسم لا دليل فقد 100%.
- تقييد مسح الواي فاي وعزل العملاء وإخفاء SSID يؤثر في النتائج.
- حماية DNS ليست جدار ناري كاملاً أو حظر تطبيقات أو فحص محتوى. التطبيقات التي تستخدم DoH خاصاً أو DNS مدمجاً قد تتجاوز DNS النظام؛ لا يمكن إثبات عدم تسربها دون Canary خارجي. لا توفر الحماية مسار جوال بديلاً أو إدارة always-on/lockdown VPN.
- WorkManager لا يضمن توقيتاً دقيقاً كل 15 دقيقة، وتؤثر سياسات بطارية الشركة والأذونات والشبكة.
- **PDF والعربية:** لا يتضمن التطبيق خط TTF عربياً أو مسار تشكيل/BiDi معقداً؛ لذلك PDF إنجليزي محمول وقد تظهر الأحرف العربية في الأسماء `?`. **استخدم JSON للنص الكامل والإرشادات الثنائية.** الإنتاج العربي في PDF يتطلب خطاً مرخصاً واختبار تشكيل واتجاه RTL، وليس تبديل الخط فقط.

### قائمة التحقق على الأجهزة الحقيقية

استخدم نقطة وصول وراوتر اختبار معزولين تملكهما.

1. **البناء:** استعد wrapper عند الحاجة، وشغّل `flutter pub get` و`flutter analyze` والاختبارات وبنيات debug/release على JDK17/SDK35، وافحص Manifest والشهادة النهائية.
2. **الموافقة والأذونات:** تحقق من القفل قبل الموافقة وبعد إلغائها، ومن الموقع الدقيق/التقريبي/المرفوض، وإيقاف خدمات الموقع، وNearby على API33+، والإشعارات، والعودة من الإعدادات، والنقر المزدوج السريع.
3. **حدود الشبكة:** اختبر الجوال فقط وغياب الواي فاي والعناوين العامة/الخارجة والأسماء وVPN آخر. على `/16` مختبري تأكد من مسح `/24` الهاتف والبوابة الحقيقية فقط، ومن الإلغاء أثناء كل مرحلة.
4. **الأجهزة وخط الأساس:** لا إنذار زائف في أول فحص مكتمل، ثم تنبيه لجهاز جديد غير موثوق، وبقاء الاسم/الثقة/OUI. احذف السجل وقيّد بيانات الواي فاي للتأكد من ربط شبكة واحدة لا لبس فيها دون دمج راوترين يشتركان في `192.168.1.1/24`.
5. **المنافذ وCVE:** Quick/Standard/مخصص، الإلغاء والنتائج الجزئية والمقارنة، عدم اعتبار منفذ مغلقاً دون إعادة اختباره، ووضع NVD المتوقف والمحلي والمتصل والمهلة والذاكرة.
6. **الراوتر:** تحويل HTTP→HTTPS والشهادات الذاتية وUPnP والمنافذ. على راوتر احتياطي اختبر زوجاً معروفاً ورفضاً كاملاً، وتأكد من فاصل الثانيتين وعدم وجود كلمة المرور في UI/logcat/SQLite/التقارير، وأن الغموض والCookies المتغيرة غير حاسمة.
7. **الواي فاي وDNS:** WPA2/WPA3/مفتوح/WPS والازدحام والأسماء المكررة وتقييد المسح. شغّل DNS مع الحماية ودونها ودون إنترنت ومع بوابة مقيدة؛ تحقق من عدم اعتبار CDN هجوماً، وكشف sinkhole، والتمييز بين فشل TLS والبصمة، وحد 5MB، وظهور «غير حاسم» بدل علامة نجاح خضراء.
8. **VPN/FGS على API34:** مع الإشعارات المسموحة تحقق من غياب `SecurityException` و`ForegroundServiceStartNotAllowedException` وخطأ `systemExempted`. افتح التطبيق من الإشعار وأوقف الخدمة من زرها، واختبر سحب الإذن من إعدادات أندرويد وموت العملية/إعادة الخدمة وتدوير النشاط والتبديل والتحديث السريع وتنظيف فشل البدء.
9. **سلك DNS والتصفية:** تحقق من NXDOMAIN لـ`malware.test` و`phishing.test` و`blocked-tracker.test` والنطاقات الفرعية، وتغلب السماح، وعمل A/AAAA/TXT وDoH المخصص. باستخدام TXT/DoH اختباري كبير، تحقق من `TC=1` عند تجاوز UDP ثم نجاح `+tcp` عبر مقاطع 1,400 بايت، وفصل EDNS/DNSSEC في الذاكرة، وعدم تخزين SERVFAIL/الاستجابات غير المطابقة أو الضخمة، وثبات الذاكرة تحت فيض الاستعلامات.
10. **التوجيه وصندوق المحظورات:** أوقف الواي فاي مع توفر الجوال وتأكد من توقف الحماية وعدم انتقال DoH للجوال. احجب نطاقات والتطبيق مغلق/منفصل ثم افتحه وتحقق من تسليم الدفعات مرة واحدة وبقائها بعد إعادة العملية وإزالة التكرار بـ`batchId` والتعافي من انشغال SQLite.
11. **الخلفية:** افحص جدولة WorkManager الفريدة وشروطها وقفلها مع الفحص الأمامي وإعادة الجدولة بعد إعادة التشغيل والإلغاء وتأثير تقييد الشركة للبطارية.
12. **السجل والتصدير والواجهة:** قارن المكتمل المتوافق فقط، وامنع حذف النشط، وتأكد من تحول الفحص المقتول إلى «متوقف». راجع عربية JSON وسلوك PDF الموثق، وRTL/LTR وتكبير الخط والشاشات الضيقة والوضعين الفاتح/الداكن وحالات الفراغ/التحميل/الخطأ وإلغاء المشاركة.
13. **مسح البيانات:** جرّبه أثناء فحص نشط (يُرفض)، وأثناء عامل خلفي (ينتظر أو يفشل بأمان دون محو الموافقة جزئياً)، وأثناء توقف VPN. تحقق من حذف الموافقة والإعدادات والقوائم وصندوق الدفعات والإشعارات وكل جداول SQLite والعودة النظيفة للإعداد الأولي.
