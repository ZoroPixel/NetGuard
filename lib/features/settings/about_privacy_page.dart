import 'package:flutter/material.dart';

import '../../core/l10n/app_localizations.dart';

class AboutPrivacyPage extends StatelessWidget {
  const AboutPrivacyPage({super.key});

  @override
  Widget build(BuildContext context) {
    final bool ar = context.l10n.isArabic;
    final List<({String title, String body})> sections = ar ? _arabic : _english;
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('about'))),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: <Widget>[
          Icon(Icons.shield_rounded, size: 64, color: Theme.of(context).colorScheme.primary),
          const SizedBox(height: 10),
          Text(context.tr('appName'), textAlign: TextAlign.center, style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w900)),
          const SizedBox(height: 6),
          Text(context.tr('version'), textAlign: TextAlign.center, style: Theme.of(context).textTheme.bodySmall),
          const SizedBox(height: 12),
          ...sections.map(
            (({String title, String body}) section) => Padding(
              padding: const EdgeInsets.only(top: 20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(section.title, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
                  const SizedBox(height: 8),
                  Text(section.body, style: const TextStyle(height: 1.65, fontSize: 15)),
                ],
              ),
            ),
          ),
          const SizedBox(height: 24),
          OutlinedButton.icon(
            onPressed: () => showLicensePage(
              context: context,
              applicationName: context.tr('appName'),
              applicationVersion: '1.0.0',
            ),
            icon: const Icon(Icons.description_outlined),
            label: Text(ar ? 'تراخيص المصدر المفتوح' : 'Open-source licenses'),
          ),
        ],
      ),
    );
  }

  static const List<({String title, String body})> _english = <({String title, String body})>[
    (
      title: 'About NetGuard',
      body: 'NetGuard is a defensive utility for the Wi-Fi network you own or are explicitly allowed to test. It uses standard TCP connections, ICMP reachability, Android NSD/mDNS, and SSDP discovery. It does not perform exploitation, ARP spoofing, packet injection, deauthentication, traffic interception of other devices, password cracking, or external-wordlist brute force.',
    ),
    (
      title: 'Data stored on this phone',
      body: 'Drift/SQLite stores scan snapshots, device names and trust marks, alerts, blocked-domain logs, custom filter rules, blocklist copies, and CVE cache. SharedPreferences stores UI and safety settings. Android backup is disabled. Clearing app data in NetGuard or Android removes this information. Factory-default credential matches never store the matching password.',
    ),
    (
      title: 'No analytics or remote scan server',
      body: 'There is no account, advertising SDK, crash-reporting SDK, analytics pipeline, or NetGuard backend. Local IP addresses, MAC/BSSID values, SSIDs, device lists, trust labels, and reports are never uploaded by the app. Reports leave the phone only when you explicitly choose the Android share sheet.',
    ),
    (
      title: 'Intentional network requests',
      body: 'Some requested features necessarily contact fixed or user-selected services: (1) DNS-over-HTTPS queries go to your chosen Cloudflare, Google, Quad9, or custom DoH provider when protection or DNS comparison runs; (2) integrity/health checks contact known domains for TLS pins, Google connectivity checks, and a maximum 5 MB Cloudflare speed test; (3) an enabled blocklist update downloads over HTTPS from its publisher URL; and (4) optional NVD lookup sends only a sanitized product name and version, never an IP, MAC, SSID, or raw banner. As with any internet connection, the contacted service can see the connection’s normal public source IP and TLS/DNS metadata; NetGuard adds no local identifiers. Public HTTP clients reject cleartext; only the validated local gateway and fixed Android captive-portal check use bounded native HTTP sockets.',
    ),
    (
      title: 'Permissions explained',
      body: 'Precise Location and enabled Location services are required by Android 10–12 (and for SSID/scan metadata) to read Wi-Fi names and nearby APs. Nearby Wi-Fi devices is requested on Android 13+. Network/Wi-Fi state and multicast permissions enable local discovery. Notifications provide new-device alerts and VPN status. VpnService permission creates only an on-device DNS filter; BIND_VPN_SERVICE restricts the service to Android. Foreground-service permission keeps the DNS filter reliable. NetGuard does not read GPS coordinates or neighbor MACs from /proc/net/arp.',
    ),
    (
      title: 'Security limits and your choices',
      body: 'Findings such as evil-twin, DNS mismatch, pin mismatch, and vendor/type guesses are heuristics, not proof of attack. Certificate roots and the compact OUI/CVE assets may age. Background checks run at Android’s discretion, at most every 15 minutes. You can disable background checks, remote lists, and online CVE lookup, change DoH providers, or erase all local data at any time.',
    ),
  ];

  static const List<({String title, String body})> _arabic = <({String title, String body})>[
    (
      title: 'حول نتغارد',
      body: 'نتغارد أداة دفاعية لشبكة الواي فاي التي تملكها أو لديك إذن صريح باختبارها. يستخدم اتصالات TCP العادية وICMP واكتشاف NSD/mDNS وSSDP. لا ينفذ استغلالاً أو انتحال ARP أو حقن الحزم أو فصل الأجهزة أو اعتراض بياناتها أو كسر كلمات المرور أو التخمين بقوائم خارجية.',
    ),
    (
      title: 'البيانات المحفوظة على الهاتف',
      body: 'يحفظ Drift/SQLite لقطات الفحص وأسماء الأجهزة وعلامات الثقة والتنبيهات وسجل النطاقات المحظورة وقواعد التصفية ونسخ القوائم ونتائج CVE المخزنة. تحفظ SharedPreferences إعدادات الواجهة والأمان. النسخ الاحتياطي في أندرويد معطل. مسح البيانات من التطبيق أو أندرويد يحذف هذه المعلومات. عند نجاح كلمة مرور افتراضية لا تُحفظ كلمة المرور المطابقة أبداً.',
    ),
    (
      title: 'لا تحليلات ولا خادم فحص بعيد',
      body: 'لا توجد حسابات أو حزم إعلانات أو تقارير أعطال أو تحليلات أو خادم خاص بنتغارد. لا يرفع التطبيق عناوين IP المحلية أو MAC/BSSID أو أسماء الشبكات أو قوائم الأجهزة أو التقارير. لا يغادر التقرير الهاتف إلا عندما تختار المشاركة بنفسك من قائمة أندرويد.',
    ),
    (
      title: 'الاتصالات الخارجية المقصودة',
      body: 'تتطلب بعض الميزات التي تطلبها اتصالات ثابتة أو تختارها: (1) تذهب استعلامات DoH إلى Cloudflare أو Google أو Quad9 أو خادمك المخصص أثناء الحماية أو مقارنة DNS؛ (2) تتصل فحوصات السلامة بنطاقات معروفة للشهادات وفحص اتصال Google واختبار سرعة Cloudflare بحد أقصى 5MB؛ (3) ينزّل تحديث القائمة المفعّل عبر HTTPS من رابط ناشرها؛ (4) يرسل بحث NVD الاختياري اسم المنتج والإصدار المنقّيين فقط، دون IP أو MAC أو SSID أو لافتة خام. وكما في أي اتصال إنترنت، ترى الخدمة عنوان IP العام الطبيعي للاتصال وبيانات TLS/DNS، لكن نتغارد لا يضيف أي معرفات محلية. ترفض برمجيات HTTP العامة الاتصال غير المشفر؛ ويقتصر HTTP على مقابس أصلية محدودة للبوابة المحلية الموثقة وفحص البوابة المقيدة الثابت في أندرويد.',
    ),
    (
      title: 'شرح الأذونات',
      body: 'يطلب أندرويد الموقع الدقيق وتشغيل خدمات الموقع لقراءة اسم الشبكة ونقاط الوصول القريبة. يُطلب إذن أجهزة الواي فاي القريبة على أندرويد 13+. تتيح أذونات حالة الشبكة والبث المتعدد الاكتشاف المحلي. تعرض الإشعارات التنبيهات وحالة VPN. ينشئ VpnService مرشح DNS محلياً فقط، ويحصر BIND_VPN_SERVICE الخدمة بنظام أندرويد. تُبقي خدمة المقدمة المرشح مستقراً. لا يقرأ نتغارد إحداثيات GPS أو عناوين الجيران من /proc/net/arp.',
    ),
    (
      title: 'حدود النتائج وخياراتك',
      body: 'تلميحات الشبكة المزدوجة واختلاف DNS أو البصمات وتخمين الشركة والنوع هي مؤشرات وليست إثبات اختراق. قد تتقادم بصمات الجذور وجداول OUI وCVE الصغيرة. تعمل الفحوصات الخلفية وفق جدولة أندرويد كل 15 دقيقة على الأقل. يمكنك إيقاف الخلفية والقوائم البعيدة وبحث CVE، أو تغيير DoH، أو محو جميع البيانات في أي وقت.',
    ),
  ];
}
