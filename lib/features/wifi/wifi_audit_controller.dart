import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';

class WifiAuditState {
  const WifiAuditState({
    this.loading = true,
    this.running = false,
    this.hasResult = false,
    this.completed = 0,
    this.total = 5,
    this.result,
    this.checks = const <AuditCheckModel>[],
    this.scanId,
    this.errorCode,
    this.errorMessage,
  });

  final bool loading;
  final bool running;
  final bool hasResult;
  final int completed;
  final int total;
  final WifiAuditResult? result;
  final List<AuditCheckModel> checks;
  final String? scanId;
  final String? errorCode;
  final String? errorMessage;

  WifiAuditState copyWith({
    bool? loading,
    bool? running,
    bool? hasResult,
    int? completed,
    int? total,
    WifiAuditResult? result,
    List<AuditCheckModel>? checks,
    String? scanId,
    String? errorCode,
    String? errorMessage,
    bool clearError = false,
  }) =>
      WifiAuditState(
        loading: loading ?? this.loading,
        running: running ?? this.running,
        hasResult: hasResult ?? this.hasResult,
        completed: completed ?? this.completed,
        total: total ?? this.total,
        result: result ?? this.result,
        checks: checks ?? this.checks,
        scanId: scanId ?? this.scanId,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
      );
}

final StateNotifierProvider<WifiAuditController, WifiAuditState> wifiAuditControllerProvider =
    StateNotifierProvider<WifiAuditController, WifiAuditState>((Ref ref) => WifiAuditController(ref));

class WifiAuditController extends StateNotifier<WifiAuditState> {
  WifiAuditController(this._ref) : super(const WifiAuditState()) {
    _subscription = _ref.read(platformServiceProvider).wifiEvents.listen(_enqueue);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _chain = Future<void>.value();
  List<AuditCheckModel> _sessionChecks = <AuditCheckModel>[];
  WifiAuditResult? _previousResult;
  List<AuditCheckModel> _previousChecks = <AuditCheckModel>[];
  bool _previousHasResult = false;

  Future<void> loadLatest() async {
    if (!state.running) state = const WifiAuditState();
    final NetworkDetails? network = await _ref.read(currentNetworkProvider.notifier).ready;
    if (network == null) {
      state = state.copyWith(loading: false);
      return;
    }
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final List<ScanRecord> scans = await db.getScans(networkKey: network.networkKey, scanType: 'wifi', limit: 25);
    ScanRecord? scan;
    for (final ScanRecord candidate in scans) {
      if (candidate.summary['audit'] is Map && candidate.summary['cancelled'] != true && !candidate.summary.containsKey('error')) {
        scan = candidate;
        break;
      }
    }
    if (scan == null) {
      state = state.copyWith(loading: false);
      return;
    }
    final dynamic rawAudit = scan.summary['audit'];
    final List<StoredCheck> stored = await db.getChecks(scan!.id);
    state = state.copyWith(
      loading: false,
      hasResult: rawAudit is Map<String, dynamic>,
      result: rawAudit is Map<String, dynamic> ? WifiAuditResult.fromMap(rawAudit) : null,
      checks: stored.map((StoredCheck item) => item.toAuditCheck()).toList(),
    );
  }

  Future<void> start(BuildContext context) async {
    if (state.running) return;
    final NetworkDetails? network = await _ref.read(permissionCoordinatorProvider).prepareScan(context);
    if (network == null) return;
    final PlatformService platform = _ref.read(platformServiceProvider);
    final String id = platform.newScanId('wifi');
    await _ref.read(appDatabaseProvider).createScan(
          id: id,
          scannedAt: DateTime.now().millisecondsSinceEpoch,
          networkName: network.displaySsid,
          networkKey: network.networkKey,
          scanType: 'wifi',
          summary: const <String, dynamic>{'started': true},
        );
    _sessionChecks = <AuditCheckModel>[];
    _previousResult = state.result;
    _previousChecks = state.checks;
    _previousHasResult = state.hasResult;
    _ref.read(currentNetworkProvider.notifier).setNetwork(network);
    state = WifiAuditState(loading: false, running: true, scanId: id);
    try {
      await platform.startWifiAudit(id);
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      await _ref.read(appDatabaseProvider).finishScan(id, <String, dynamic>{'error': details.code ?? 'START_FAILED'});
      state = state.copyWith(
        running: false,
        hasResult: _previousHasResult,
        result: _previousResult,
        checks: _previousChecks,
        errorCode: details.code,
        errorMessage: details.message,
      );
      _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }

  Future<void> cancel() async {
    final String? id = state.scanId;
    if (state.running && id != null) await _ref.read(platformServiceProvider).cancelWifiAudit(id);
  }

  void _enqueue(Map<String, dynamic> event) {
    if (event['scanId'] != state.scanId) return;
    _chain = _chain.then((_) => _handle(event)).catchError((Object error, StackTrace stack) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(running: false, errorCode: details.code, errorMessage: details.message);
    });
  }

  Future<void> _handle(Map<String, dynamic> event) async {
    final AppDatabase db = _ref.read(appDatabaseProvider);
    switch (event['event']) {
      case 'start':
      case 'progress':
        state = state.copyWith(completed: asInt(event['completed']), total: asInt(event['total'], 5));
      case 'check':
        final AuditCheckModel check = AuditCheckModel.fromMap(channelMap(event['check']));
        _sessionChecks = <AuditCheckModel>[
          ..._sessionChecks.where((AuditCheckModel item) => item.id != check.id),
          check,
        ];
        state = state.copyWith(checks: List<AuditCheckModel>.of(_sessionChecks));
      case 'complete':
        final String id = event['scanId'] as String;
        final bool cancelled = event['cancelled'] == true;
        WifiAuditResult? result;
        if (!cancelled && event['audit'] is Map) {
          result = WifiAuditResult.fromMap(channelMap(event['audit']));
          if (_sessionChecks.isEmpty && event['checks'] is List) {
            _sessionChecks = (event['checks'] as List<dynamic>)
                .map((dynamic item) => AuditCheckModel.fromMap(channelMap(item)))
                .toList();
          }
        }
        await db.saveChecks(id, 'wifi', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{
          'cancelled': cancelled,
          if (result != null) 'audit': result.toJson(),
        });
        state = state.copyWith(
          loading: false,
          running: false,
          hasResult: cancelled ? _previousHasResult : result != null,
          result: cancelled ? _previousResult : result,
          checks: cancelled ? _previousChecks : List<AuditCheckModel>.of(_sessionChecks),
          completed: cancelled ? state.completed : state.total,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
      case 'error':
        final String id = event['scanId'] as String;
        await db.saveChecks(id, 'wifi', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{'error': event['code'] ?? 'WIFI_AUDIT_FAILED'});
        state = state.copyWith(
          running: false,
          hasResult: _previousHasResult,
          result: _previousResult,
          checks: _previousChecks,
          errorCode: event['code'] as String?,
          errorMessage: event['message'] as String?,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }
}
