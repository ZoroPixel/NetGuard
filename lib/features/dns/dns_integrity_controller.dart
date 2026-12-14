import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';

class DnsAuditState {
  const DnsAuditState({
    this.loading = true,
    this.running = false,
    this.hasResult = false,
    this.completed = 0,
    this.total = 6,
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
  final List<AuditCheckModel> checks;
  final String? scanId;
  final String? errorCode;
  final String? errorMessage;

  DnsAuditState copyWith({
    bool? loading,
    bool? running,
    bool? hasResult,
    int? completed,
    int? total,
    List<AuditCheckModel>? checks,
    String? scanId,
    String? errorCode,
    String? errorMessage,
    bool clearError = false,
  }) =>
      DnsAuditState(
        loading: loading ?? this.loading,
        running: running ?? this.running,
        hasResult: hasResult ?? this.hasResult,
        completed: completed ?? this.completed,
        total: total ?? this.total,
        checks: checks ?? this.checks,
        scanId: scanId ?? this.scanId,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
      );
}

final StateNotifierProvider<DnsAuditController, DnsAuditState> dnsAuditControllerProvider =
    StateNotifierProvider<DnsAuditController, DnsAuditState>((Ref ref) => DnsAuditController(ref));

class DnsAuditController extends StateNotifier<DnsAuditState> {
  DnsAuditController(this._ref) : super(const DnsAuditState()) {
    _subscription = _ref.read(platformServiceProvider).scanEvents.listen(_enqueue);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _chain = Future<void>.value();
  List<AuditCheckModel> _sessionChecks = <AuditCheckModel>[];
  List<AuditCheckModel> _previousChecks = <AuditCheckModel>[];
  bool _previousHasResult = false;

  Future<void> loadLatest() async {
    final NetworkDetails? network = await _ref.read(currentNetworkProvider.notifier).ready;
    if (network == null) {
      state = state.copyWith(loading: false);
      return;
    }
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final List<ScanRecord> scans = await db.getScans(networkKey: network.networkKey, scanType: 'dns', limit: 25);
    ScanRecord? latest;
    for (final ScanRecord candidate in scans) {
      if (candidate.summary['started'] != true && candidate.summary['cancelled'] != true && !candidate.summary.containsKey('error')) {
        latest = candidate;
        break;
      }
    }
    if (latest == null) {
      state = const DnsAuditState(loading: false);
      return;
    }
    final List<StoredCheck> checks = await db.getChecks(latest.id);
    state = DnsAuditState(
      loading: false,
      hasResult: checks.isNotEmpty,
      checks: checks.map((StoredCheck item) => item.toAuditCheck()).toList(),
    );
  }

  Future<void> start(BuildContext context) async {
    if (state.running) return;
    final NetworkDetails? network = await _ref.read(permissionCoordinatorProvider).prepareScan(context);
    if (network == null) return;
    final PlatformService platform = _ref.read(platformServiceProvider);
    final String id = platform.newScanId('dns');
    await _ref.read(appDatabaseProvider).createScan(
          id: id,
          scannedAt: DateTime.now().millisecondsSinceEpoch,
          networkName: network.displaySsid,
          networkKey: network.networkKey,
          scanType: 'dns',
          summary: const <String, dynamic>{'started': true},
        );
    _sessionChecks = <AuditCheckModel>[];
    _previousChecks = state.checks;
    _previousHasResult = state.hasResult;
    _ref.read(currentNetworkProvider.notifier).setNetwork(network);
    state = DnsAuditState(loading: false, running: true, scanId: id);
    try {
      await platform.startDnsAudit(id);
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      await _ref.read(appDatabaseProvider).finishScan(id, <String, dynamic>{'error': details.code ?? 'START_FAILED'});
      state = state.copyWith(
        running: false,
        hasResult: _previousHasResult,
        checks: _previousChecks,
        errorCode: details.code,
        errorMessage: details.message,
      );
      _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }

  Future<void> cancel() async {
    final String? id = state.scanId;
    if (state.running && id != null) await _ref.read(platformServiceProvider).cancelScan(id);
  }

  void _enqueue(Map<String, dynamic> event) {
    if (event['kind'] != 'dns' || event['scanId'] != state.scanId) return;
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
        state = state.copyWith(completed: asInt(event['completed']), total: asInt(event['total'], 6));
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
        if (_sessionChecks.isEmpty && event['checks'] is List) {
          _sessionChecks = (event['checks'] as List<dynamic>)
              .map((dynamic item) => AuditCheckModel.fromMap(channelMap(item)))
              .toList();
        }
        await db.saveChecks(id, 'dns', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{
          'cancelled': cancelled,
          'checks': _sessionChecks.length,
          'durationMs': asInt(event['durationMs']),
        });
        state = state.copyWith(
          running: false,
          hasResult: cancelled ? _previousHasResult : _sessionChecks.isNotEmpty,
          checks: cancelled ? _previousChecks : List<AuditCheckModel>.of(_sessionChecks),
          completed: cancelled ? state.completed : state.total,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
      case 'error':
        final String id = event['scanId'] as String;
        await db.saveChecks(id, 'dns', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{'error': event['code'] ?? 'SCAN_FAILED'});
        state = state.copyWith(
          running: false,
          hasResult: _previousHasResult,
          checks: _previousChecks,
          errorCode: event['code'] as String?,
          errorMessage: event['message'] as String?,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }
}
