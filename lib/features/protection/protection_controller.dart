import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/utils/domain_utils.dart';
import '../../core/widgets/common.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';
import '../onboarding/permission_rationale_page.dart';

class ProtectionState {
  const ProtectionState({
    this.loading = true,
    this.running = false,
    this.busy = false,
    this.syncing = false,
    this.blockedTotal = 0,
    this.ruleCount = 0,
    this.upstreamId = 'cloudflare',
    this.vpnConflict = false,
    this.revoked = false,
    this.logs = const <BlockedDomainRecord>[],
    this.allowlist = const <FilterRule>[],
    this.blocklist = const <FilterRule>[],
    this.errorCode,
    this.errorMessage,
  });

  final bool loading;
  final bool running;
  final bool busy;
  final bool syncing;
  final int blockedTotal;
  final int ruleCount;
  final String upstreamId;
  final bool vpnConflict;
  final bool revoked;
  final List<BlockedDomainRecord> logs;
  final List<FilterRule> allowlist;
  final List<FilterRule> blocklist;
  final String? errorCode;
  final String? errorMessage;

  ProtectionState copyWith({
    bool? loading,
    bool? running,
    bool? busy,
    bool? syncing,
    int? blockedTotal,
    int? ruleCount,
    String? upstreamId,
    bool? vpnConflict,
    bool? revoked,
    List<BlockedDomainRecord>? logs,
    List<FilterRule>? allowlist,
    List<FilterRule>? blocklist,
    String? errorCode,
    String? errorMessage,
    bool clearError = false,
    bool clearRevoked = false,
  }) =>
      ProtectionState(
        loading: loading ?? this.loading,
        running: running ?? this.running,
        busy: busy ?? this.busy,
        syncing: syncing ?? this.syncing,
        blockedTotal: blockedTotal ?? this.blockedTotal,
        ruleCount: ruleCount ?? this.ruleCount,
        upstreamId: upstreamId ?? this.upstreamId,
        vpnConflict: vpnConflict ?? this.vpnConflict,
        revoked: clearRevoked ? false : revoked ?? this.revoked,
        logs: logs ?? this.logs,
        allowlist: allowlist ?? this.allowlist,
        blocklist: blocklist ?? this.blocklist,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
      );
}

final StateNotifierProvider<ProtectionController, ProtectionState> protectionControllerProvider =
    StateNotifierProvider<ProtectionController, ProtectionState>((Ref ref) => ProtectionController(ref));

class ProtectionController extends StateNotifier<ProtectionState> {
  ProtectionController(this._ref) : super(const ProtectionState()) {
    _subscription = _ref.read(platformServiceProvider).protectionEvents.listen(_enqueue);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _chain = Future<void>.value();

  Future<void> initialize() async {
    await Future.wait<void>(<Future<void>>[refreshStatus(), reloadLocal()]);
  }

  Future<void> reset() async {
    state = const ProtectionState();
    await initialize();
  }

  Future<void> refreshStatus() async {
    try {
      final Map<String, dynamic> status = await _ref.read(platformServiceProvider).protectionStatus();
      state = state.copyWith(
        loading: false,
        running: status['running'] == true,
        blockedTotal: asInt(status['blockedTotal']),
        upstreamId: status['upstreamId'] as String? ?? _ref.read(settingsProvider).dnsUpstream,
        vpnConflict: status['vpnConflict'] == true,
        clearError: true,
      );
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(loading: false, errorCode: details.code, errorMessage: details.message);
    }
  }

  Future<void> reloadLocal() async {
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final List<dynamic> values = await Future.wait<dynamic>(<Future<dynamic>>[
      db.getBlockedDomains(limit: 100),
      db.getFilterRules('allow'),
      db.getFilterRules('block'),
    ]);
    state = state.copyWith(
      loading: false,
      logs: values[0] as List<BlockedDomainRecord>,
      allowlist: values[1] as List<FilterRule>,
      blocklist: values[2] as List<FilterRule>,
    );
  }

  Future<void> toggle(BuildContext context, bool enable) async {
    if (state.busy) return;
    state = state.copyWith(busy: true, clearError: true, clearRevoked: true);
    try {
      if (!enable) {
        await _ref.read(platformServiceProvider).stopVpn();
        state = state.copyWith(running: false);
        await Future<void>.delayed(const Duration(milliseconds: 250));
        await refreshStatus();
        return;
      }
      if (!context.mounted) return;
      final bool notificationsAllowed = await _ref.read(permissionCoordinatorProvider).ensureNotifications(context);
      if (!context.mounted) return;
      if (!notificationsAllowed) {
        showAppSnackBar(context, context.tr('permissionDenied'), error: true);
        return;
      }
      final bool rationale = await PermissionRationalePage.show(context, PermissionTopic.vpn);
      if (!rationale) return;
      await syncConfig();
      final bool prepared = await _ref.read(platformServiceProvider).prepareVpn();
      if (!prepared) {
        if (context.mounted) showAppSnackBar(context, context.tr('vpnPermissionDenied'));
        return;
      }
      await _ref.read(platformServiceProvider).startVpn();
      await Future<void>.delayed(const Duration(milliseconds: 450));
      await refreshStatus();
    } catch (error) {
      final AppPlatformError details = error is _ProtectionConfigException
          ? AppPlatformError(error.code, error.code)
          : describePlatformError(error);
      state = state.copyWith(errorCode: details.code, errorMessage: details.message);
      if (context.mounted) {
        showAppSnackBar(
          context,
          context.errorText(details.code),
          error: true,
        );
      }
    } finally {
      state = state.copyWith(busy: false);
    }
  }

  Future<void> syncConfig() async {
    final AppSettings settings = _ref.read(settingsProvider);
    if (settings.dnsUpstream == 'custom' && !isValidDohUrl(settings.customDohUrl)) {
      throw const _ProtectionConfigException('INVALID_DOH_URL');
    }
    state = state.copyWith(syncing: true);
    try {
      final AppDatabase db = _ref.read(appDatabaseProvider);
      final Set<String> starter = await _ref.read(blocklistServiceProvider).starterDomains();
      final Set<String> remote = await db.getEnabledRemoteDomains();
      final List<FilterRule> customBlock = await db.getFilterRules('block');
      final List<FilterRule> allow = await db.getFilterRules('allow');
      if (allow.length > 10000) throw const _ProtectionConfigException('TOO_MANY_RULES');
      // Preserve user rules and the bundled starter first if multiple remote lists exceed
      // the native 100,000-rule memory ceiling.
      final Set<String> blocked = <String>{
        ...customBlock.map((FilterRule rule) => rule.domain),
        ...starter,
        ...remote,
      }.take(100000).toSet();
      final Set<String> allowed = allow.map((FilterRule rule) => rule.domain).toSet();
      await _ref.read(platformServiceProvider).updateFilterConfig(
            upstreamId: settings.dnsUpstream,
            customDohUrl: settings.dnsUpstream == 'custom' ? settings.customDohUrl : null,
            blockedDomains: blocked,
            allowlistDomains: allowed,
            languageCode: settings.localeCode,
          );
      state = state.copyWith(ruleCount: blocked.length, upstreamId: settings.dnsUpstream, clearError: true);
    } finally {
      state = state.copyWith(syncing: false);
    }
  }

  Future<void> changeUpstream(String upstream, {String? customUrl}) async {
    await _ref.read(settingsProvider.notifier).setDnsUpstream(upstream, customUrl: customUrl);
    final AppSettings settings = _ref.read(settingsProvider);
    if (settings.dnsUpstream == 'custom' && !isValidDohUrl(settings.customDohUrl)) {
      state = state.copyWith(upstreamId: upstream, errorCode: 'INVALID_DOH_URL');
      return;
    }
    if (state.running) await syncConfig();
    state = state.copyWith(upstreamId: upstream, clearError: true);
  }

  Future<String?> addRule(String input, String type) async {
    final String? domain = normalizeDomain(input);
    if (domain == null) return 'invalidDomain';
    await _ref.read(appDatabaseProvider).putFilterRule(domain, type);
    await reloadLocal();
    if (state.running) await syncConfig();
    return null;
  }

  Future<void> removeRule(String domain) async {
    await _ref.read(appDatabaseProvider).deleteFilterRule(domain);
    await reloadLocal();
    if (state.running) await syncConfig();
  }

  Future<void> clearLogs() async {
    await _ref.read(appDatabaseProvider).clearBlockedDomains();
    await reloadLocal();
  }

  Future<void> resetCounter() async {
    await _ref.read(platformServiceProvider).resetBlockedCounter();
    state = state.copyWith(blockedTotal: 0);
  }

  void _enqueue(Map<String, dynamic> event) {
    _chain = _chain.then((_) => _handle(event)).catchError((Object error, StackTrace stack) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(errorCode: details.code, errorMessage: details.message);
    });
  }

  Future<void> _handle(Map<String, dynamic> event) async {
    switch (event['type']) {
      case 'status':
        final bool wasRunning = state.running;
        final bool running = event['running'] == true;
        state = state.copyWith(
          loading: false,
          running: running,
          blockedTotal: asInt(event['blockedTotal'], state.blockedTotal),
          ruleCount: asInt(event['ruleCount'], state.ruleCount),
          upstreamId: event['upstreamId'] as String? ?? state.upstreamId,
          revoked: event['revoked'] == true || (wasRunning && !running && event['reason'] == 'revoked'),
        );
      case 'blockedBatch':
        final List<Map<String, dynamic>> entries = (event['entries'] as List<dynamic>? ?? const <dynamic>[])
            .map<Map<String, dynamic>>(channelMap)
            .toList();
        final String batchId = event['batchId'] as String? ?? '';
        for (int attempt = 0; attempt < 4; attempt++) {
          try {
            await _ref.read(appDatabaseProvider).addBlockedBatch(
                  batchId,
                  asInt(event['timestamp']),
                  entries,
                );
            break;
          } catch (_) {
            if (attempt == 3) rethrow;
            // WorkManager may hold a short write transaction; native also retries unacked IDs.
            await Future<void>.delayed(Duration(milliseconds: 150 * (1 << attempt)));
          }
        }
        if (batchId.isNotEmpty) {
          await _ref.read(platformServiceProvider).acknowledgeBlockedBatch(batchId);
        }
        final List<BlockedDomainRecord> logs = await _ref.read(appDatabaseProvider).getBlockedDomains(limit: 100);
        state = state.copyWith(
          blockedTotal: asInt(event['blockedTotal'], state.blockedTotal),
          logs: logs,
        );
      case 'error':
        state = state.copyWith(
          running: event['code'] == 'VPN_PERMISSION_REVOKED' ? false : state.running,
          errorCode: event['code'] as String?,
          errorMessage: event['message'] as String?,
        );
    }
  }
}

class _ProtectionConfigException implements Exception {
  const _ProtectionConfigException(this.code);
  final String code;
}
