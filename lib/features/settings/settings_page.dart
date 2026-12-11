import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:permission_handler/permission_handler.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/utils/domain_utils.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import '../devices/device_scan_controller.dart';
import '../dns/dns_integrity_controller.dart';
import '../ports/port_scan_controller.dart';
import '../protection/blocklist_sources_page.dart';
import '../protection/protection_controller.dart';
import '../router/router_check_controller.dart';
import '../wifi/wifi_audit_controller.dart';
import 'about_privacy_page.dart';

class SettingsPage extends ConsumerStatefulWidget {
  const SettingsPage({super.key});

  @override
  ConsumerState<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends ConsumerState<SettingsPage> {
  late double _concurrency;
  late double _timeout;
  bool _busy = false;
  bool _backgroundBusy = false;
  bool _notificationsBusy = false;

  @override
  void initState() {
    super.initState();
    final AppSettings settings = ref.read(settingsProvider);
    _concurrency = settings.scanConcurrency.toDouble();
    _timeout = settings.scanTimeoutMs.toDouble();
  }

  Future<void> _syncBackground(bool enabled) async {
    final AppSettings settings = ref.read(settingsProvider);
    await ref.read(platformServiceProvider).setBackgroundMonitoring(
          enabled: enabled,
          notifications: settings.notificationsEnabled && settings.newDeviceNotifications,
          databasePath: ref.read(appDatabaseProvider).filePath,
          languageCode: settings.localeCode,
        );
  }

  Future<void> _setBackground(bool value) async {
    if (_backgroundBusy || _busy) return;
    setState(() => _backgroundBusy = true);
    try {
      if (value && !await ref.read(permissionCoordinatorProvider).ensureNotifications(context)) return;
      if (!mounted) return;
      await _syncBackground(value);
      await ref.read(settingsProvider.notifier).setBackgroundMonitoring(value);
    } catch (_) {
      if (mounted) showAppSnackBar(context, context.tr('errorGeneric'), error: true);
    } finally {
      if (mounted) setState(() => _backgroundBusy = false);
    }
  }

  Future<void> _setNotifications({bool? enabled, bool? newDevices}) async {
    if (_notificationsBusy || _busy) return;
    setState(() => _notificationsBusy = true);
    try {
      if ((enabled == true || newDevices == true) &&
          !await ref.read(permissionCoordinatorProvider).ensureNotifications(context)) {
        return;
      }
      if (!mounted) return;
      await ref.read(settingsProvider.notifier).setNotifications(enabled: enabled, newDevices: newDevices);
      final AppSettings settings = ref.read(settingsProvider);
      await _syncBackground(settings.backgroundMonitoring);
      if (settings.notificationsEnabled == false) await ref.read(notificationServiceProvider).cancelAll();
    } catch (_) {
      if (mounted) showAppSnackBar(context, context.tr('errorGeneric'), error: true);
    } finally {
      if (mounted) setState(() => _notificationsBusy = false);
    }
  }

  Future<void> _clearAll() async {
    final bool scanActive = ref.read(deviceScanControllerProvider).running ||
        ref.read(portScanControllerProvider).running ||
        ref.read(routerCheckControllerProvider).running ||
        ref.read(wifiAuditControllerProvider).running ||
        ref.read(dnsAuditControllerProvider).running;
    if (scanActive) {
      showAppSnackBar(context, context.tr('error.SCAN_IN_PROGRESS'), error: true);
      return;
    }
    final bool confirmed = await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (BuildContext dialogContext) => AlertDialog(
            icon: const Icon(Icons.delete_forever_outlined),
            title: Text(dialogContext.tr('clearDataTitle')),
            content: Text(dialogContext.tr('clearDataBody')),
            actions: <Widget>[
              TextButton(onPressed: () => Navigator.pop(dialogContext, false), child: Text(dialogContext.tr('cancel'))),
              FilledButton(
                style: FilledButton.styleFrom(backgroundColor: Theme.of(dialogContext).colorScheme.error),
                onPressed: () => Navigator.pop(dialogContext, true),
                child: Text(dialogContext.tr('clearDataConfirm')),
              ),
            ],
          ),
        ) ??
        false;
    if (!confirmed || !mounted) return;
    setState(() => _busy = true);
    try {
      final platform = ref.read(platformServiceProvider);
      await platform.stopVpn();
      for (int attempt = 0; attempt < 15; attempt++) {
        final Map<String, dynamic> status = await platform.protectionStatus();
        if (status['running'] != true) break;
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      if (await platform.protectionStatus().then((Map<String, dynamic> status) => status['running'] == true)) {
        throw StateError('VPN is still stopping');
      }
      // Acquire/drain native scan work before destructively changing any persisted filter rules.
      await platform.clearNativeData();
      await platform.clearProtectionData();
      await ref.read(notificationServiceProvider).cancelAll();
      await ref.read(appDatabaseProvider).clearAll();
      ref
        ..invalidate(deviceScanControllerProvider)
        ..invalidate(portScanControllerProvider)
        ..invalidate(routerCheckControllerProvider)
        ..invalidate(wifiAuditControllerProvider)
        ..invalidate(dnsAuditControllerProvider)
        ..invalidate(currentNetworkProvider)
        ..invalidate(dashboardDataProvider)
        ..invalidate(scanHistoryProvider)
        ..invalidate(alertsProvider);
      await ref.read(protectionControllerProvider.notifier).reset();
      await ref.read(settingsProvider.notifier).resetToDefaults();
    } catch (_) {
      if (mounted) showAppSnackBar(context, context.tr('errorGeneric'), error: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final AppSettings settings = ref.watch(settingsProvider);
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('settingsTitle'))),
      body: Stack(
        children: <Widget>[
          ListView(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
            children: <Widget>[
              SectionTitle(context.tr('language')),
              SegmentedButton<String>(
                segments: <ButtonSegment<String>>[
                  ButtonSegment<String>(value: 'ar', label: Text(context.tr('arabic'))),
                  ButtonSegment<String>(value: 'en', label: Text(context.tr('english'))),
                ],
                selected: <String>{settings.localeCode},
                onSelectionChanged: (Set<String> value) => ref.read(settingsProvider.notifier).setLocale(value.first),
              ),
              SectionTitle(context.tr('theme')),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: SegmentedButton<ThemeMode>(
                segments: <ButtonSegment<ThemeMode>>[
                  ButtonSegment<ThemeMode>(value: ThemeMode.system, label: Text(context.tr('themeSystem')), icon: const Icon(Icons.brightness_auto_outlined)),
                  ButtonSegment<ThemeMode>(value: ThemeMode.light, label: Text(context.tr('themeLight')), icon: const Icon(Icons.light_mode_outlined)),
                  ButtonSegment<ThemeMode>(value: ThemeMode.dark, label: Text(context.tr('themeDark')), icon: const Icon(Icons.dark_mode_outlined)),
                ],
                selected: <ThemeMode>{settings.themeMode},
                onSelectionChanged: (Set<ThemeMode> value) => ref.read(settingsProvider.notifier).setThemeMode(value.first),
                ),
              ),
              const Divider(height: 30),
              SectionTitle(context.tr('scanIntensity')),
              Text(context.tr('concurrency', <String, Object?>{'count': _concurrency.round()})),
              Slider(
                value: _concurrency,
                min: 10,
                max: 100,
                divisions: 18,
                label: _concurrency.round().toString(),
                onChanged: (double value) => setState(() => _concurrency = value),
                onChangeEnd: (double value) => ref.read(settingsProvider.notifier).setScanTuning(concurrency: value.round()),
              ),
              Text(context.tr('socketTimeout', <String, Object?>{'seconds': (_timeout / 1000).toStringAsFixed(1)})),
              Slider(
                value: _timeout,
                min: 500,
                max: 3000,
                divisions: 5,
                label: '${(_timeout / 1000).toStringAsFixed(1)} s',
                onChanged: (double value) => setState(() => _timeout = value),
                onChangeEnd: (double value) => ref.read(settingsProvider.notifier).setScanTuning(timeoutMs: value.round()),
              ),
              Text(
                context.tr('scanIntensityNote'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(height: 1.45, color: Theme.of(context).colorScheme.onSurfaceVariant),
              ),
              const Divider(height: 30),
              SectionTitle(context.tr('backgroundMonitoring')),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: settings.backgroundMonitoring,
                onChanged: _backgroundBusy || _busy ? null : _setBackground,
                title: Text(context.tr('backgroundMonitoring')),
                subtitle: Text(context.tr('backgroundIntervalNote')),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: settings.notificationsEnabled,
                onChanged: _notificationsBusy || _busy ? null : (bool value) => _setNotifications(enabled: value),
                title: Text(context.tr('notifications')),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: settings.newDeviceNotifications,
                onChanged: settings.notificationsEnabled && !_notificationsBusy && !_busy
                    ? (bool value) => _setNotifications(newDevices: value)
                    : null,
                title: Text(context.tr('newDeviceAlerts')),
              ),
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: TextButton.icon(
                  onPressed: openAppSettings,
                  icon: const Icon(Icons.app_settings_alt_outlined),
                  label: Text(context.tr('openSettings')),
                ),
              ),
              const Divider(height: 30),
              const _DnsSettings(),
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.playlist_add_check_circle_outlined),
                title: Text(context.tr('blocklistSources')),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => Navigator.of(context).push<void>(
                  MaterialPageRoute<void>(builder: (_) => const BlocklistSourcesPage()),
                ),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: settings.cveEnabled,
                onChanged: (bool value) => ref.read(settingsProvider.notifier).setCveEnabled(value),
                title: Text(context.tr('cveOnline')),
                subtitle: Text(context.tr('cveOnlineNote')),
              ),
              const Divider(height: 30),
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.privacy_tip_outlined),
                title: Text(context.tr('about')),
                subtitle: Text(context.tr('version')),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => Navigator.of(context).push<void>(
                  MaterialPageRoute<void>(builder: (_) => const AboutPrivacyPage()),
                ),
              ),
              const SizedBox(height: 14),
              OutlinedButton.icon(
                style: OutlinedButton.styleFrom(foregroundColor: Theme.of(context).colorScheme.error),
                onPressed: _busy ? null : _clearAll,
                icon: const Icon(Icons.delete_forever_outlined),
                label: Text(context.tr('clearAllData')),
              ),
            ],
          ),
          if (_busy) const ColoredBox(color: Color(0x55000000), child: Center(child: CircularProgressIndicator())),
        ],
      ),
    );
  }
}

class _DnsSettings extends ConsumerWidget {
  const _DnsSettings();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final AppSettings settings = ref.watch(settingsProvider);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        SectionTitle(context.tr('upstream')),
        DropdownButtonFormField<String>(
          value: settings.dnsUpstream,
          items: <DropdownMenuItem<String>>[
            const DropdownMenuItem<String>(value: 'cloudflare', child: Text('Cloudflare • 1.1.1.1')),
            const DropdownMenuItem<String>(value: 'google', child: Text('Google DNS')),
            const DropdownMenuItem<String>(value: 'quad9', child: Text('Quad9 • 9.9.9.9')),
            DropdownMenuItem<String>(value: 'custom', child: Text(context.tr('customDoh'))),
          ],
          onChanged: (String? value) async {
            if (value == null) return;
            String? custom;
            if (value == 'custom') {
              custom = await _askCustomUrl(context, settings.customDohUrl);
              if (custom == null) return;
            }
            try {
              await ref.read(protectionControllerProvider.notifier).changeUpstream(value, customUrl: custom);
            } catch (_) {
              if (context.mounted) showAppSnackBar(context, context.tr('errorGeneric'), error: true);
            }
          },
        ),
      ],
    );
  }

  static Future<String?> _askCustomUrl(BuildContext context, String initial) async {
    final TextEditingController controller = TextEditingController(text: initial);
    final String? result = await showDialog<String>(
      context: context,
      builder: (BuildContext dialogContext) => AlertDialog(
        title: Text(dialogContext.tr('customDoh')),
        content: TextField(
          controller: controller,
          autofocus: true,
          autocorrect: false,
          keyboardType: TextInputType.url,
          textDirection: TextDirection.ltr,
          decoration: InputDecoration(hintText: dialogContext.tr('customDohHint')),
        ),
        actions: <Widget>[
          TextButton(onPressed: () => Navigator.pop(dialogContext), child: Text(dialogContext.tr('cancel'))),
          FilledButton(
            onPressed: () {
              final String value = controller.text.trim();
              if (isValidDohUrl(value)) {
                Navigator.pop(dialogContext, value);
              } else {
                showAppSnackBar(dialogContext, dialogContext.tr('error.INVALID_DOH_URL'), error: true);
              }
            },
            child: Text(dialogContext.tr('save')),
          ),
        ],
      ),
    );
    controller.dispose();
    return result;
  }
}
