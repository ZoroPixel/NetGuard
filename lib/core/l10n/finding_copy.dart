class FindingText {
  const FindingText({
    required this.title,
    required this.meaning,
    required this.risk,
    required this.fix,
  });

  final String title;
  final String meaning;
  final String risk;
  final String fix;
}

class _BilingualFinding {
  const _BilingualFinding(this.ar, this.en);
  final FindingText ar;
  final FindingText en;
}

abstract final class FindingCatalog {
  static FindingText forCheck(String id, bool arabic) {
    final _BilingualFinding? finding = _checks[id];
    if (finding != null) return arabic ? finding.ar : finding.en;
    return arabic ? _unknown.ar : _unknown.en;
  }

  static FindingText forPort(int port, String risk, bool arabic) {
    final _BilingualFinding? specific = _ports[port];
    if (specific != null) return arabic ? specific.ar : specific.en;
    final _BilingualFinding generic = switch (risk) {
      'critical' => _criticalPort,
      'high' => _highPort,
      'medium' => _mediumPort,
      _ => _normalPort,
    };
    return arabic ? generic.ar : generic.en;
  }

  static const _BilingualFinding _unknown = _BilingualFinding(
    FindingText(
      title: 'نتيجة فحص',
      meaning: 'أعاد الفحص نتيجة تحتاج إلى مراجعة التفاصيل التقنية المرفقة.',
      risk: 'تعتمد الخطورة على حالة النتيجة والتفاصيل؛ النتائج التحذيرية ليست دليلاً على اختراق.',
      fix: 'راجع التفاصيل، وأعد الفحص بعد تحديث الراوتر أو إعدادات الجهاز.',
    ),
    FindingText(
      title: 'Audit result',
      meaning: 'The check returned a result; review the attached technical details.',
      risk: 'Risk depends on the status and evidence. A warning alone is not proof of compromise.',
      fix: 'Review the evidence and re-run the check after updating the router or device settings.',
    ),
  );

  static const Map<String, _BilingualFinding> _checks = <String, _BilingualFinding>{
    'devices.new_untrusted': _BilingualFinding(
      FindingText(
        title: 'أجهزة جديدة غير موثوقة',
        meaning: 'ظهرت أجهزة لم تكن في آخر خط أساس لهذه الشبكة ولم تراجعها بعد.',
        risk: 'قد يكون جهازاً جديداً لك أو لضيف، أو وصولاً غير مصرح به إن لم تتعرف عليه.',
        fix: 'راجع قائمة الأجهزة وسمِّ المعروف منها ووثّقه. إن لم تعرف جهازاً فغيّر كلمة مرور الواي فاي وراجع قائمة الراوتر.',
      ),
      FindingText(
        title: 'New untrusted devices',
        meaning: 'Devices absent from the previous baseline appeared and have not been reviewed.',
        risk: 'They may be your own/guest devices, or unauthorized access if you recognize none of them.',
        fix: 'Review, name, and trust known devices. If one is unfamiliar, change Wi-Fi credentials and inspect the router client list.',
      ),
    ),
    'ports.risky_exposed': _BilingualFinding(
      FindingText(
        title: 'منافذ حساسة مفتوحة على الأجهزة',
        meaning: 'كشفت الفحوصات المحفوظة خدمات مثل إدارة الأجهزة أو الملفات أو قواعد البيانات على شبكتك.',
        risk: 'تزيد المنافذ غير اللازمة فرص الوصول غير المصرح به، خصوصاً مع برنامج قديم أو كلمة مرور ضعيفة.',
        fix: 'افتح تفاصيل الجهاز ونتائج المنافذ، وأوقف الخدمات غير اللازمة وحدّثها وقيّد الوصول إليها.',
      ),
      FindingText(
        title: 'Sensitive ports open on devices',
        meaning: 'Saved scans found administration, file-sharing, or database services on your LAN.',
        risk: 'Unnecessary services increase unauthorized-access risk, especially when outdated or weakly authenticated.',
        fix: 'Open device/port details, disable unused services, patch software, and restrict access.',
      ),
    ),
    'router.admin_http': _BilingualFinding(
      FindingText(
        title: 'صفحة إدارة الراوتر عبر HTTP',
        meaning: 'يفحص هذا ما إذا كانت صفحة دخول الراوتر متاحة دون تشفير HTTPS، أو ما إذا كان HTTP يحوّل مباشرة إلى HTTPS.',
        risk: 'عند استخدام HTTP فقط يمكن لجهاز على الشبكة نفسها قراءة كلمة مرور الإدارة أو تعديل الجلسة. بقاء HTTP متاحاً بجانب HTTPS يزيد فرص الخطأ.',
        fix: 'افتح إعدادات الراوتر عبر https://، وفعّل HTTPS للإدارة المحلية، ثم عطّل HTTP أو اجعله يحوّل إلى HTTPS فقط. لا تفعّل الإدارة من الإنترنت.',
      ),
      FindingText(
        title: 'Router admin panel over HTTP',
        meaning: 'Checks whether the router login is available without HTTPS encryption, or whether HTTP strictly redirects to HTTPS.',
        risk: 'With HTTP only, another device on the LAN could read the admin password or alter the session. Leaving HTTP enabled alongside HTTPS increases mistakes.',
        fix: 'Open the router with https://, enable local HTTPS administration, then disable HTTP or force an HTTPS redirect. Keep remote internet administration disabled.',
      ),
    ),
    'router.telnet': _BilingualFinding(
      FindingText(
        title: 'خدمة Telnet على الراوتر',
        meaning: 'Telnet بروتوكول قديم لإدارة الجهاز نصياً دون تشفير.',
        risk: 'مرتفعة: تنتقل كلمات المرور والأوامر بنص واضح، وقد تحتوي الخدمة القديمة على ثغرات.',
        fix: 'أوقف Telnet من صفحة إدارة الراوتر. استخدم واجهة HTTPS فقط، وحدّث النظام الثابت إذا لم يمكن إيقافها.',
      ),
      FindingText(
        title: 'Telnet on the router',
        meaning: 'Telnet is an old command-line administration protocol with no encryption.',
        risk: 'High: passwords and commands travel in cleartext, and legacy Telnet services often carry vulnerabilities.',
        fix: 'Disable Telnet in router settings. Prefer the HTTPS admin interface and update firmware if Telnet cannot be disabled.',
      ),
    ),
    'router.ftp': _BilingualFinding(
      FindingText(
        title: 'خدمة FTP على الراوتر',
        meaning: 'قد يشغّل الراوتر FTP لمشاركة ملفات USB أو إدارة الملفات عبر الشبكة.',
        risk: 'مرتفعة عند الحاجة إلى سرية الملفات: FTP التقليدي يرسل بيانات الدخول والملفات بلا تشفير وقد يسمح بالوصول المجهول.',
        fix: 'أوقف FTP ومشاركة USB إن لم تكن تستخدمها. استخدم مشاركة حديثة مشفرة بحساب قوي، ولا تعرض FTP للإنترنت.',
      ),
      FindingText(
        title: 'FTP on the router',
        meaning: 'Some routers run FTP for USB storage or file sharing on the LAN.',
        risk: 'High when file confidentiality matters: traditional FTP exposes credentials and files in cleartext and may permit anonymous access.',
        fix: 'Disable FTP/USB sharing if unused. Use a modern authenticated sharing method and never forward FTP to the internet.',
      ),
    ),
    'router.ssh': _BilingualFinding(
      FindingText(
        title: 'خدمة SSH على الراوتر',
        meaning: 'SSH يوفّر إدارة نصية مشفرة للراوتر، وقد يكون مفعّلاً افتراضياً أو من قبل المالك.',
        risk: 'متوسطة إن لم تكن تستخدمه: SSH مشفر، لكنه يضيف مدخلاً يمكن مهاجمته إذا كانت كلمة المرور ضعيفة أو النظام قديماً.',
        fix: 'أوقف SSH إن لم تكن تحتاجه. إن احتجته فاستخدم مفاتيح بدلاً من كلمات المرور، وحدّث النظام، واقصره على شبكتك المحلية.',
      ),
      FindingText(
        title: 'SSH on the router',
        meaning: 'SSH provides encrypted command-line administration and may be enabled by default or by an administrator.',
        risk: 'Medium if unused: SSH is encrypted, but it adds an attack surface when passwords are weak or firmware is outdated.',
        fix: 'Disable SSH if unnecessary. Otherwise require keys, keep firmware updated, and restrict SSH to the local network.',
      ),
    ),
    'router.upnp': _BilingualFinding(
      FindingText(
        title: 'اكتشاف UPnP على الراوتر',
        meaning: 'UPnP يسمح للأجهزة والتطبيقات داخل الشبكة باكتشاف الراوتر وقد يطلب فتح منافذ تلقائياً.',
        risk: 'متوسطة: جهاز مخترق أو تطبيق سيئ قد يطلب كشف خدمة داخلية إلى الإنترنت دون أن تلاحظ. عدم استجابة SSDP لا يضمن تعطيل كل UPnP.',
        fix: 'راجع إعداد UPnP في الراوتر وأوقفه إن لم تحتج إلى فتح منافذ تلقائي. راجع جدول Port Forwarding واحذف القواعد غير المعروفة.',
      ),
      FindingText(
        title: 'UPnP discovered on the router',
        meaning: 'UPnP lets LAN devices discover the router and may let apps request automatic port forwarding.',
        risk: 'Medium: compromised devices or unwanted apps could expose internal services. No SSDP response does not prove every UPnP feature is off.',
        fix: 'Disable UPnP if automatic forwarding is unnecessary, and review the router’s port-forwarding table for unknown rules.',
      ),
    ),
    'router.firmware': _BilingualFinding(
      FindingText(
        title: 'طراز الراوتر والنظام الثابت',
        meaning: 'يعتمد التعرف على ترويسات HTTP/SSDP ولافتات الخدمة، وقد يخفي الراوتر هذه المعلومات.',
        risk: 'هذه معلومة مساعدة وليست حكماً بالأمان. الإصدار القديم قد يحتوي على ثغرات معروفة حتى لو نجحت الفحوصات الأخرى.',
        fix: 'قارن الإصدار بصفحة الدعم الرسمية للشركة، ونزّل التحديث منها فقط، وفعّل التحديث التلقائي إن توفر. خذ نسخة من الإعدادات أولاً.',
      ),
      FindingText(
        title: 'Router model and firmware',
        meaning: 'Identification uses HTTP/SSDP headers and service banners; some routers intentionally hide them.',
        risk: 'Informational, not a safety verdict. Old firmware can contain known vulnerabilities even when other checks pass.',
        fix: 'Compare the version with the manufacturer’s official support page, update only from that source, and enable automatic updates when available.',
      ),
    ),
    'router.default_credentials': _BilingualFinding(
      FindingText(
        title: 'كلمات المرور الافتراضية للراوتر',
        meaning: 'بعد تأكيدك الإضافي، جُرّبت قائمة مضمّنة صغيرة (10 أزواج كحد أقصى) ببطء على تسجيل دخول الراوتر. لا تُحفظ كلمة المرور المطابقة في السجل.',
        risk: 'حرجة إذا نجح زوج افتراضي: أي شخص يصل إلى شبكتك قد يغيّر DNS أو فتح المنافذ أو إعدادات الواي فاي. عدم دعم نموذج الدخول يعني أن النتيجة غير حاسمة.',
        fix: 'غيّر كلمة مرور الإدارة فوراً إلى عبارة فريدة طويلة، ولا تستخدم كلمة مرور الواي فاي نفسها. حدّث النظام وأعد الفحص. إن كان النموذج غير مدعوم فتحقق يدوياً.',
      ),
      FindingText(
        title: 'Router factory-default credentials',
        meaning: 'After your extra confirmation, at most 10 bundled well-known pairs are tried slowly against the router login. A matching password is never saved.',
        risk: 'Critical if a default works: anyone on the LAN could change DNS, forwarding, or Wi-Fi settings. An unsupported login form means the result is inconclusive.',
        fix: 'Immediately set a long, unique admin password different from Wi-Fi, update firmware, and re-test. Check manually if the login flow was unsupported.',
      ),
    ),
    'wifi.encryption': _BilingualFinding(
      FindingText(
        title: 'تشفير شبكة الواي فاي',
        meaning: 'يتم تقدير نوع الحماية من قدرات نقطة الوصول المتصلة: Open أو WEP أو WPA أو WPA2 أو WPA3.',
        risk: 'الشبكة المفتوحة وWEP خطران جداً، وWPA الأصلي قديم. وضع WPA/WPA2 الانتقالي أقل أماناً من WPA2-AES/CCMP النقي أو WPA3.',
        fix: 'استخدم WPA3-SAE إن دعمته كل أجهزتك، أو WPA2-AES/CCMP فقط مع عبارة مرور طويلة وفريدة. أوقف WEP وWPA/TKIP والوضع المختلط إن أمكن.',
      ),
      FindingText(
        title: 'Wi-Fi encryption',
        meaning: 'Reads the connected access point’s advertised security: Open, WEP, WPA, WPA2, or WPA3.',
        risk: 'Open and WEP are severe risks; original WPA is obsolete. WPA/WPA2 transition mode is weaker than pure WPA2-AES/CCMP or WPA3.',
        fix: 'Use WPA3-SAE where all devices support it, otherwise WPA2-AES/CCMP only with a long unique passphrase. Disable WEP, WPA/TKIP, and transition mode when possible.',
      ),
    ),
    'wifi.wps': _BilingualFinding(
      FindingText(
        title: 'ميزة WPS',
        meaning: 'تبحث عن إعلان WPS في قدرات نقطة الوصول، وهي ميزة للاتصال السريع بزر أو رمز PIN.',
        risk: 'قد يسمح WPS PIN بتخمين الرمز والوصول إلى الشبكة حتى مع تشفير قوي. إعلان WPS لا يعني أن الهجوم ناجح.',
        fix: 'أوقف WPS تماماً وخصوصاً WPS PIN من إعدادات الراوتر، وأضف الأجهزة بكلمة مرور الواي فاي العادية.',
      ),
      FindingText(
        title: 'Wi-Fi Protected Setup (WPS)',
        meaning: 'Checks the access point’s advertised capabilities for WPS push-button or PIN enrollment.',
        risk: 'WPS PIN has a history of guessing attacks that can bypass strong Wi-Fi encryption. Advertising WPS is not proof of compromise.',
        fix: 'Turn off WPS, especially PIN mode, in router settings and join devices with the normal Wi-Fi passphrase.',
      ),
    ),
    'wifi.evil_twin': _BilingualFinding(
      FindingText(
        title: 'تلميح شبكة مزدوجة (Evil Twin)',
        meaning: 'يقارن نقاط الوصول التي تحمل اسم شبكتك نفسه، ويبحث عن اختلاف التشفير أو بادئات أجهزة متعددة بإشارات متقاربة.',
        risk: 'قد تكون نقطة مزيفة تحاول تقليد شبكتك، لكن أنظمة Mesh والمقويات والشبكات متعددة النطاقات تسبب نتائج مشابهة بصورة طبيعية. هذا تلميح وليس إثباتاً.',
        fix: 'تحقق من عناوين BSSID في صفحة الراوتر والمقويات التي تملكها. لا تتصل إذا اختلف التشفير فجأة، وافصل وأعد الاتصال بالنقطة المعروفة عند الشك.',
      ),
      FindingText(
        title: 'Possible evil-twin hint',
        meaning: 'Compares APs sharing your SSID for inconsistent security or multiple hardware prefixes at similar signal strength.',
        risk: 'A rogue AP could mimic your SSID, but mesh systems, extenders, and multi-band routers legitimately look similar. This is a hint, not proof.',
        fix: 'Compare BSSIDs with your own router/extenders. Do not join if security changes unexpectedly; reconnect to a verified AP when unsure.',
      ),
    ),
    'wifi.weak_nearby': _BilingualFinding(
      FindingText(
        title: 'شبكات قريبة مفتوحة أو ضعيفة',
        meaning: 'قائمة معلوماتية بنقاط وصول قريبة تعلن Open أو WEP أو WPA الأصلي، وليست بالضرورة شبكتك.',
        risk: 'لا تؤثر شبكة الجيران عليك مباشرة، لكن الاتصال بشبكة مفتوحة أو ضعيفة قد يكشف بياناتك أو يعرضك لنقطة وصول خادعة.',
        fix: 'لا تتصل بشبكات عامة غير موثوقة، وأوقف الانضمام التلقائي إليها. إن كانت إحداها شبكتك فغيّر تشفيرها إلى WPA2 أو WPA3.',
      ),
      FindingText(
        title: 'Open or weak nearby networks',
        meaning: 'An informational list of nearby APs advertising Open, WEP, or legacy WPA; they are not necessarily yours.',
        risk: 'A neighbor’s weak AP does not directly weaken yours, but joining one can expose traffic or enable rogue-AP tricks.',
        fix: 'Avoid untrusted open networks and disable auto-join. If one is yours, switch it to WPA2 or WPA3.',
      ),
    ),
    'wifi.channel_congestion': _BilingualFinding(
      FindingText(
        title: 'ازدحام قنوات الواي فاي',
        meaning: 'يحسب عدد نقاط الوصول الظاهرة في كل قناة. العدد مؤشر مبسط ولا يقيس استخدام الهواء الفعلي أو التداخل غير المعلن.',
        risk: 'الازدحام يسبب بطئاً وانقطاعاً أكثر من كونه خطراً أمنياً.',
        fix: 'في نطاق 2.4GHz جرّب القنوات 1 أو 6 أو 11 الأقل ازدحاماً بعرض 20MHz، أو استخدم 5/6GHz إن كانت أجهزتك تدعمه.',
      ),
      FindingText(
        title: 'Wi-Fi channel congestion',
        meaning: 'Counts visible APs per channel. This simple indicator does not measure actual airtime or non-Wi-Fi interference.',
        risk: 'Congestion mainly affects speed and reliability rather than security.',
        fix: 'On 2.4GHz try the least busy of channels 1, 6, or 11 at 20MHz width, or use 5/6GHz where supported.',
      ),
    ),
    'dns.hijack': _BilingualFinding(
      FindingText(
        title: 'مقارنة DNS وإعادة التوجيه',
        meaning: 'يقارن حل نطاقات معروفة عبر DNS النظام مع Cloudflare وGoogle DoH، ويبحث عن العناوين الوهمية أو الاختلافات.',
        risk: 'اختلاف النتائج العامة أمر طبيعي لشبكات CDN، لكن إرجاع 0.0.0.0 أو عنوان خاص لنطاق عام قد يدل على حظر أو اختطاف DNS. توقف الخادم يعطي نتيجة غير حاسمة.',
        fix: 'راجع DNS في الراوتر والهاتف واستخدم DoH موثوقاً، وحدّث الراوتر وغيّر كلمة مروره. أعد الفحص مع فصل VPN أو مرشحات أخرى قبل الحكم.',
      ),
      FindingText(
        title: 'DNS hijack comparison',
        meaning: 'Compares system DNS answers for known domains with Cloudflare and Google DoH and looks for sinkholes or mismatches.',
        risk: 'Different public CDN addresses are normal; 0.0.0.0/private answers for public domains may indicate filtering or hijacking. Resolver outages are inconclusive.',
        fix: 'Review router/phone DNS, use a trusted DoH provider, and secure/update the router. Repeat without other VPN/filter apps before drawing conclusions.',
      ),
    ),
    'dns.leak': _BilingualFinding(
      FindingText(
        title: 'فحص تسريب DNS أثناء الحماية',
        meaning: 'يتحقق من أن شبكة VPN تعلن خادم DNS الافتراضي المحلي فقط ويقارن إجابة اختبارية مع DoH.',
        risk: 'تسريب DNS قد يكشف أسماء المواقع لمزود الشبكة ويتجاوز الحظر. التطبيقات التي تستخدم DNS مدمجاً خاصاً بها قد لا تمر عبر مرشح النظام.',
        fix: 'أبقِ حماية نتغارد نشطة وافصل VPN الآخر. راجع إعدادات Private DNS والمتصفح، وأعد الفحص. النتيجة تقديرية وليست اختبار Canary خارجياً.',
      ),
      FindingText(
        title: 'DNS leak check while protected',
        meaning: 'Checks that the VPN network advertises only NetGuard’s virtual DNS and compares a sample answer with DoH.',
        risk: 'Leaks can reveal visited domain names and bypass blocking. Apps with their own hardcoded resolver may bypass the system filter.',
        fix: 'Keep NetGuard active, disconnect other VPNs, review Android Private DNS/browser DNS settings, and re-test. This heuristic is not an external canary test.',
      ),
    ),
    'dns.mitm': _BilingualFinding(
      FindingText(
        title: 'تلميح اعتراض HTTPS (MITM)',
        meaning: 'يتحقق من شهادات TLS لنطاقات معروفة ويقارن بصمات SHA-256 في السلسلة الموثوقة بقائمة مضمّنة من الجذور/الشهادات.',
        risk: 'فشل التحقق من الشهادة مهم. اختلاف البصمة قد يعني برنامج مراقبة أو بوابة دخول أو تغييراً مشروعاً لدى الجهة المصدرة؛ ليس دليلاً قاطعاً على هجوم.',
        fix: 'لا تدخل بيانات حساسة عند تحذير الشهادة. احذف شهادات CA غير المعروفة، وافصل بوابة الدخول/المرشحات، وحدّث الهاتف، وأعد الفحص من شبكة موثوقة.',
      ),
      FindingText(
        title: 'HTTPS interception (MITM) hint',
        meaning: 'Validates TLS for known domains and compares SHA-256 fingerprints in the validated chain with bundled root/leaf pins.',
        risk: 'Certificate validation failure matters. A pin mismatch can also mean inspection software, a captive portal, or a legitimate CA change—not certain attack.',
        fix: 'Do not enter sensitive data through a certificate warning. Remove unknown CA certificates, disconnect inspection/portals, update Android, and re-test.',
      ),
    ),
    'dns.captive_portal': _BilingualFinding(
      FindingText(
        title: 'بوابة دخول للشبكة (Captive Portal)',
        meaning: 'يطلب صفحة فحص اتصال قياسية تتوقع رمز HTTP 204 دون تحويل، عبر HTTP وHTTPS.',
        risk: 'التحويل شائع في الفنادق والمقاهي وقد يعترض تصفحك حتى تسجل الدخول؛ قد يحدث أيضاً أثناء انقطاع الإنترنت أو التصفية.',
        fix: 'افتح المتصفح وأكمل صفحة الشبكة الرسمية إن كنت تعرفها. لا تدخل كلمات مرور مهمة عبر بوابة غير موثوقة، وتحقق من اتصال الراوتر بالإنترنت.',
      ),
      FindingText(
        title: 'Captive portal detection',
        meaning: 'Requests standard connectivity endpoints that should return HTTP 204 without redirection over HTTP and HTTPS.',
        risk: 'Hotels and cafés commonly redirect traffic until sign-in; outages and filtering can cause similar results.',
        fix: 'Complete the verified network sign-in page in a browser, avoid sensitive logins on unknown portals, and check the router’s internet link.',
      ),
    ),
    'dns.latency': _BilingualFinding(
      FindingText(
        title: 'زمن استجابة الإنترنت',
        meaning: 'متوسط زمن خمسة طلبات HTTPS صغيرة إلى نقطة ثابتة، ويشمل زمن DNS وTLS وليس ping فقط.',
        risk: 'الزمن المرتفع يسبب بطئاً وتهنيجاً في المكالمات والألعاب، ولا يشير عادة إلى مشكلة أمنية.',
        fix: 'اقترب من الراوتر، وقلل التداخل والتنزيلات المتوازية، وجرّب 5GHz أو كابل للراوتر. أعد القياس في أوقات مختلفة.',
      ),
      FindingText(
        title: 'Internet latency',
        meaning: 'Average time for five small HTTPS requests, including DNS and TLS setup; this is application latency rather than ICMP ping.',
        risk: 'High latency hurts calls, games, and responsiveness; it is usually a quality issue, not a security issue.',
        fix: 'Move closer to the router, reduce interference and parallel downloads, try 5GHz, and compare at different times.',
      ),
    ),
    'dns.packet_loss': _BilingualFinding(
      FindingText(
        title: 'تقدير فقد الاتصالات',
        meaning: 'نسبة طلبات HTTPS الفاشلة من خمس محاولات؛ وهو تقدير بسيط لفقد الطلبات وليس قياس ICMP طويلاً.',
        risk: 'الفقد يسبب انقطاع الصفحات والمكالمات، وقد يكون بسبب إشارة ضعيفة أو ازدحام أو مشكلة لدى المزود.',
        fix: 'حسّن الإشارة والقناة، وأعد تشغيل الراوتر عند الحاجة، وكرر الفحص. إن استمر الفقد فتواصل مع مزود الخدمة مع تسجيل الأوقات.',
      ),
      FindingText(
        title: 'Request loss estimate',
        meaning: 'Percentage of failed requests among five HTTPS samples; a lightweight application-level estimate, not a long ICMP test.',
        risk: 'Loss disrupts browsing and calls and may come from weak signal, congestion, or an ISP problem.',
        fix: 'Improve signal/channel selection, retry, and restart the router if needed. Contact the ISP with timestamps if loss persists.',
      ),
    ),
    'dns.download_speed': _BilingualFinding(
      FindingText(
        title: 'تقدير سرعة التنزيل',
        meaning: 'ينزّل ملف اختبار صغير (5MB كحد أقصى) من Cloudflare ويقيس المعدل التقريبي خلال الطلب.',
        risk: 'اختبار قصير واحد يتأثر بذاكرة التخزين وازدحام الشبكة والهاتف؛ ليس حكماً نهائياً على سرعة الاشتراك ولا فحصاً أمنياً.',
        fix: 'أوقف التنزيلات الأخرى واقترب من الراوتر وكرر الاختبار. قارن باشتراكك باستخدام اختبار أطول إن لزم.',
      ),
      FindingText(
        title: 'Download speed estimate',
        meaning: 'Downloads at most a 5MB test object from Cloudflare and estimates throughput for that request.',
        risk: 'A short test is affected by caching, Wi-Fi airtime, and phone load; it is not a security check or definitive ISP measurement.',
        fix: 'Pause other downloads, improve Wi-Fi signal, and repeat. Use a longer test when comparing against your ISP plan.',
      ),
    ),
  };

  static const Map<int, _BilingualFinding> _ports = <int, _BilingualFinding>{
    23: _BilingualFinding(
      FindingText(title: 'Telnet (23)', meaning: 'منفذ إدارة قديم غير مشفر مفتوح على الجهاز.', risk: 'حرجة: يمكن قراءة بيانات الدخول والأوامر داخل الشبكة.', fix: 'عطّل Telnet فوراً واستخدم HTTPS أو SSH بمفاتيح، وحدّث الجهاز.'),
      FindingText(title: 'Telnet (23)', meaning: 'An unencrypted legacy administration port is open.', risk: 'Critical: credentials and commands can be read on the LAN.', fix: 'Disable Telnet immediately; use HTTPS or key-based SSH and update the device.'),
    ),
    21: _BilingualFinding(
      FindingText(title: 'FTP (21)', meaning: 'خدمة نقل ملفات تقليدية تقبل الاتصال.', risk: 'مرتفعة: بيانات الدخول والملفات غير مشفرة وقد يكون الدخول المجهول مفعّلاً.', fix: 'أوقف FTP إن لم تحتجه، وعطّل الدخول المجهول، واستخدم SFTP أو مشاركة مشفرة.'),
      FindingText(title: 'FTP (21)', meaning: 'A traditional file-transfer service accepts connections.', risk: 'High: credentials and files are cleartext and anonymous access may be enabled.', fix: 'Disable unused/anonymous FTP and replace it with SFTP or encrypted sharing.'),
    ),
    445: _BilingualFinding(
      FindingText(title: 'SMB (445)', meaning: 'مشاركة ملفات Windows/Samba متاحة على الشبكة.', risk: 'مرتفعة عند وجود مشاركات ضعيفة أو نظام قديم؛ استُغل SMB في هجمات انتشار واسعة.', fix: 'حدّث النظام، وأوقف SMBv1 والمشاركات غير اللازمة، واطلب حسابات قوية ولا تعرض المنفذ للإنترنت.'),
      FindingText(title: 'SMB (445)', meaning: 'Windows/Samba file sharing is reachable on the LAN.', risk: 'High with weak shares or unpatched systems; SMB has been used in major worm outbreaks.', fix: 'Patch the OS, disable SMBv1/unused shares, require strong accounts, and never expose SMB to the internet.'),
    ),
    3389: _BilingualFinding(
      FindingText(title: 'سطح المكتب البعيد RDP (3389)', meaning: 'الجهاز يقبل اتصالات سطح المكتب البعيد.', risk: 'مرتفعة: كلمات المرور الضعيفة أو الثغرات قد تمنح تحكماً كاملاً بالجهاز.', fix: 'أوقف RDP إن لم تحتجه، وفعّل NLA والتحديثات وقفل الحساب، ولا توجّه المنفذ من الإنترنت.'),
      FindingText(title: 'Remote Desktop RDP (3389)', meaning: 'The device accepts Remote Desktop connections.', risk: 'High: weak passwords or unpatched flaws can lead to full device control.', fix: 'Disable unused RDP, enable NLA/updates/account lockout, and never forward RDP to the internet.'),
    ),
    6379: _BilingualFinding(
      FindingText(title: 'Redis (6379)', meaning: 'قاعدة بيانات Redis في الذاكرة تستمع على الشبكة.', risk: 'حرجة إن كانت بلا مصادقة: قد تُقرأ البيانات أو تُعدّل وقد تُستغل إعدادات خطرة.', fix: 'اربط Redis بالواجهة المحلية فقط، وفعّل المصادقة وTLS والجدار الناري، ولا تكشفه للشبكة العامة.'),
      FindingText(title: 'Redis (6379)', meaning: 'A Redis in-memory database is listening on the network.', risk: 'Critical without authentication: data may be read/changed and dangerous features abused.', fix: 'Bind to localhost or a protected interface, require authentication/TLS/firewall rules, and never expose it publicly.'),
    ),
    2375: _BilingualFinding(
      FindingText(title: 'Docker API (2375)', meaning: 'واجهة Docker غير المشفرة متاحة عبر TCP.', risk: 'حرجة: الوصول غير المحمي قد يسمح بإنشاء حاويات والسيطرة على المضيف.', fix: 'أوقف منفذ TCP الصريح فوراً، واستخدم مقبساً محلياً أو TLS بمصادقة عميل قوية.'),
      FindingText(title: 'Docker API (2375)', meaning: 'The unencrypted Docker remote API is reachable over TCP.', risk: 'Critical: unprotected access can create containers and take over the host.', fix: 'Disable cleartext TCP immediately; use a local socket or mutually authenticated TLS.'),
    ),
  };

  static const Set<int> _databasePorts = <int>{1433, 1521, 3306, 5432, 5984, 6379, 9200, 11211, 27017};

  static const _BilingualFinding _criticalPort = _BilingualFinding(
    FindingText(title: 'خدمة حساسة مكشوفة', meaning: 'هذا المنفذ يتيح خدمة إدارية أو بيانات حساسة للأجهزة الأخرى.', risk: 'حرجة إذا لم تكن محمية بقوة أو لا تحتاجها.', fix: 'أوقف الخدمة أو قيّدها بجدار ناري ومصادقة قوية وتحديثات.'),
    FindingText(title: 'Sensitive exposed service', meaning: 'This port exposes administrative access or sensitive data to other devices.', risk: 'Critical if not strongly protected or not needed.', fix: 'Disable it or restrict it with firewall rules, strong authentication, and updates.'),
  );

  static const _BilingualFinding _highPort = _BilingualFinding(
    FindingText(title: 'منفذ مرتفع الخطورة', meaning: 'منفذ مفتوح يوفّر وصولاً إلى ملفات أو قاعدة بيانات أو إدارة الجهاز.', risk: 'مرتفعة عند وجود إعدادات افتراضية أو برنامج قديم أو غياب المصادقة.', fix: 'أوقفه إن لم تحتجه، وقيّد الوصول إلى أجهزة محددة، وفعّل المصادقة والتحديث.'),
    FindingText(title: 'High-risk open port', meaning: 'An open service provides file, database, or device administration access.', risk: 'High with default settings, outdated software, or missing authentication.', fix: 'Disable unused services, restrict allowed clients, and enable authentication and updates.'),
  );

  static const _BilingualFinding _mediumPort = _BilingualFinding(
    FindingText(title: 'خدمة تحتاج إلى ضبط', meaning: 'الخدمة مشروعة غالباً لكنها تزيد الواجهة المتاحة للأجهزة على الشبكة.', risk: 'متوسطة؛ تعتمد على كلمة المرور والإصدار والحاجة الفعلية.', fix: 'تأكد أنك تحتاج الخدمة، وحدّثها واستخدم مصادقة قوية وقيّد الوصول.'),
    FindingText(title: 'Service requiring review', meaning: 'Often legitimate, but it increases the attack surface visible to LAN devices.', risk: 'Medium; actual risk depends on credentials, version, and necessity.', fix: 'Confirm you need it, patch it, use strong authentication, and restrict access.'),
  );

  static const _BilingualFinding _normalPort = _BilingualFinding(
    FindingText(title: 'منفذ TCP مفتوح', meaning: 'قبل الجهاز اتصال TCP على هذا المنفذ خلال الفحص. وجود منفذ مفتوح ليس ثغرة بحد ذاته.', risk: 'منخفضة أو معلوماتية ما دامت الخدمة مقصودة ومحدّثة ومحمية.', fix: 'تعرّف على البرنامج الذي يستخدم المنفذ، وأغلق ما لا تحتاجه، وحافظ على التحديثات.'),
    FindingText(title: 'Open TCP port', meaning: 'The device accepted a TCP connection. An open port alone is not a vulnerability.', risk: 'Low/informational when the service is intentional, updated, and protected.', fix: 'Identify the owning program, close services you do not need, and keep the rest updated.'),
  );

  /// Used by callers that want to label any exposed database consistently.
  static bool isDatabasePort(int port) => _databasePorts.contains(port);
}
