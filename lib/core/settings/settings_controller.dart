import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

class BlocklistSourceSetting {
  const BlocklistSourceSetting({required this.url, required this.enabled});

  factory BlocklistSourceSetting.fromJson(Map<String, dynamic> json) => BlocklistSourceSetting(
        url: json['url'] as String? ?? '',
        enabled: json['enabled'] == true,
      );

  final String url;
  final bool enabled;

  BlocklistSourceSetting copyWith({String? url, bool? enabled}) => BlocklistSourceSetting(
        url: url ?? this.url,
        enabled: enabled ?? this.enabled,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{'url': url, 'enabled': enabled};
}

class AppSettings {
  const AppSettings({
    this.localeCode = 'ar',
    this.themeMode = ThemeMode.system,
    this.onboardingCompleted = false,
    this.consentAccepted = false,
    this.scanConcurrency = 50,
    this.scanTimeoutMs = 1000,
    this.backgroundMonitoring = false,
    this.notificationsEnabled = true,
    this.newDeviceNotifications = true,
    this.dnsUpstream = 'cloudflare',
    this.customDohUrl = '',
    this.cveEnabled = false,
    this.blocklistSources = const <BlocklistSourceSetting>[
      BlocklistSourceSetting(
        url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
        enabled: false,
      ),
    ],
  });

  final String localeCode;
  final ThemeMode themeMode;
  final bool onboardingCompleted;
  final bool consentAccepted;
  final int scanConcurrency;
  final int scanTimeoutMs;
  final bool backgroundMonitoring;
  final bool notificationsEnabled;
  final bool newDeviceNotifications;
  final String dnsUpstream;
  final String customDohUrl;
  final bool cveEnabled;
  final List<BlocklistSourceSetting> blocklistSources;

  Locale get locale => Locale(localeCode);

  AppSettings copyWith({
    String? localeCode,
    ThemeMode? themeMode,
    bool? onboardingCompleted,
    bool? consentAccepted,
    int? scanConcurrency,
    int? scanTimeoutMs,
    bool? backgroundMonitoring,
    bool? notificationsEnabled,
    bool? newDeviceNotifications,
    String? dnsUpstream,
    String? customDohUrl,
    bool? cveEnabled,
    List<BlocklistSourceSetting>? blocklistSources,
  }) =>
      AppSettings(
        localeCode: localeCode ?? this.localeCode,
        themeMode: themeMode ?? this.themeMode,
        onboardingCompleted: onboardingCompleted ?? this.onboardingCompleted,
        consentAccepted: consentAccepted ?? this.consentAccepted,
        scanConcurrency: scanConcurrency ?? this.scanConcurrency,
        scanTimeoutMs: scanTimeoutMs ?? this.scanTimeoutMs,
        backgroundMonitoring: backgroundMonitoring ?? this.backgroundMonitoring,
        notificationsEnabled: notificationsEnabled ?? this.notificationsEnabled,
        newDeviceNotifications: newDeviceNotifications ?? this.newDeviceNotifications,
        dnsUpstream: dnsUpstream ?? this.dnsUpstream,
        customDohUrl: customDohUrl ?? this.customDohUrl,
        cveEnabled: cveEnabled ?? this.cveEnabled,
        blocklistSources: blocklistSources ?? this.blocklistSources,
      );
}

class SettingsController extends StateNotifier<AppSettings> {
  SettingsController(this._preferences) : super(_read(_preferences));

  final SharedPreferences _preferences;

  static AppSettings _read(SharedPreferences prefs) {
    List<BlocklistSourceSetting> sources = const AppSettings().blocklistSources;
    final String? rawSources = prefs.getString('blocklist_sources');
    if (rawSources != null) {
      try {
        final List<dynamic> decoded = jsonDecode(rawSources) as List<dynamic>;
        sources = decoded
            .whereType<Map<String, dynamic>>()
            .map(BlocklistSourceSetting.fromJson)
            .where((BlocklistSourceSetting source) => source.url.isNotEmpty)
            .toList();
      } on FormatException {
        // Keep the safe default source when preferences contain malformed JSON.
      }
    }
    final String themeName = prefs.getString('theme_mode') ?? ThemeMode.system.name;
    return AppSettings(
      localeCode: prefs.getString('locale_code') == 'en' ? 'en' : 'ar',
      themeMode: ThemeMode.values.asNameMap()[themeName] ?? ThemeMode.system,
      onboardingCompleted: prefs.getBool('onboarding_completed') ?? false,
      consentAccepted: prefs.getBool('consent_accepted') ?? false,
      scanConcurrency: (prefs.getInt('scan_concurrency') ?? 50).clamp(10, 100).toInt(),
      scanTimeoutMs: (prefs.getInt('scan_timeout_ms') ?? 1000).clamp(500, 3000).toInt(),
      backgroundMonitoring: prefs.getBool('background_monitoring') ?? false,
      notificationsEnabled: prefs.getBool('notifications_enabled') ?? true,
      newDeviceNotifications: prefs.getBool('new_device_notifications') ?? true,
      dnsUpstream: prefs.getString('dns_upstream') ?? 'cloudflare',
      customDohUrl: prefs.getString('custom_doh_url') ?? '',
      cveEnabled: prefs.getBool('cve_enabled') ?? false,
      blocklistSources: sources,
    );
  }

  Future<void> completeOnboarding() async {
    state = state.copyWith(onboardingCompleted: true);
    await _preferences.setBool('onboarding_completed', true);
  }

  Future<void> setConsent(bool accepted) async {
    state = state.copyWith(consentAccepted: accepted);
    await _preferences.setBool('consent_accepted', accepted);
  }

  Future<void> setLocale(String code) async {
    final String safeCode = code == 'en' ? 'en' : 'ar';
    state = state.copyWith(localeCode: safeCode);
    await _preferences.setString('locale_code', safeCode);
  }

  Future<void> setThemeMode(ThemeMode mode) async {
    state = state.copyWith(themeMode: mode);
    await _preferences.setString('theme_mode', mode.name);
  }

  Future<void> setScanTuning({int? concurrency, int? timeoutMs}) async {
    final int safeConcurrency = (concurrency ?? state.scanConcurrency).clamp(10, 100).toInt();
    final int safeTimeout = (timeoutMs ?? state.scanTimeoutMs).clamp(500, 3000).toInt();
    state = state.copyWith(scanConcurrency: safeConcurrency, scanTimeoutMs: safeTimeout);
    await _preferences.setInt('scan_concurrency', safeConcurrency);
    await _preferences.setInt('scan_timeout_ms', safeTimeout);
  }

  Future<void> setBackgroundMonitoring(bool enabled) async {
    state = state.copyWith(backgroundMonitoring: enabled);
    await _preferences.setBool('background_monitoring', enabled);
  }

  Future<void> setNotifications({bool? enabled, bool? newDevices}) async {
    state = state.copyWith(
      notificationsEnabled: enabled,
      newDeviceNotifications: newDevices,
    );
    if (enabled != null) await _preferences.setBool('notifications_enabled', enabled);
    if (newDevices != null) await _preferences.setBool('new_device_notifications', newDevices);
  }

  Future<void> setDnsUpstream(String upstream, {String? customUrl}) async {
    state = state.copyWith(dnsUpstream: upstream, customDohUrl: customUrl);
    await _preferences.setString('dns_upstream', upstream);
    if (customUrl != null) await _preferences.setString('custom_doh_url', customUrl);
  }

  Future<void> setCveEnabled(bool enabled) async {
    state = state.copyWith(cveEnabled: enabled);
    await _preferences.setBool('cve_enabled', enabled);
  }

  Future<void> setBlocklistSources(List<BlocklistSourceSetting> sources) async {
    state = state.copyWith(blocklistSources: sources);
    await _preferences.setString(
      'blocklist_sources',
      jsonEncode(sources.map((BlocklistSourceSetting source) => source.toJson()).toList()),
    );
  }

  Future<void> resetToDefaults() async {
    await _preferences.clear();
    state = const AppSettings();
  }
}
