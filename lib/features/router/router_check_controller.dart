import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';

class RouterCheckState {
  const RouterCheckState({
    this.loading = true,
    this.running = false,
    this.mode,
    this.completed = 0,
    this.total = 0,
    this.checks = const <String, AuditCheckModel>{},
    this.scanId,
    this.errorCode,
    this.errorMessage,
  });

  final bool loading;
  final bool running;
  final String? mode;
  final int completed;
  final int total;
  final Map<String, AuditCheckModel> checks;
  final String? scanId;
  final String? errorCode;
  final String? errorMessage;

  RouterCheckState copyWith({
    bool? loading,
    bool? running,
    String? mode,
    int? completed,
    int? total,
    Map<String, AuditCheckModel>? checks,
    String? scanId,
    String? errorCode,
    String? errorMessage,
    bool clearMode = false,
    bool clearError = false,
  }) =>
      RouterCheckState(
        loading: loading ?? this.loading,
        running: running ?? this.running,
        mode: clearMode ? null : mode ?? this.mode,
        completed: completed ?? this.completed,
        total: total ?? this.total,
        checks: checks ?? this.checks,
        scanId: scanId ?? this.scanId,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
      );
}

final StateNotifierProvider<RouterCheckController, RouterCheckState> routerCheckControllerProvider =
    StateNotifierProvider<RouterCheckController, RouterCheckState>((Ref ref) => RouterCheckController(ref));

class RouterCheckController extends StateNotifier<RouterCheckState> {
  RouterCheckController(this._ref) : super(const RouterCheckState()) {
    _subscription = _ref.read(platformServiceProvider).scanEvents.listen(_enqueue);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _chain = Future<void>.value();
  List<AuditCheckModel> _sessionChecks = <AuditCheckModel>[];
  Map<String, AuditCheckModel> _previousChecks = const <String, AuditCheckModel>{};

  Future<void> loadLatest() async {
    final NetworkDetails? network = await _ref.read(currentNetworkProvider.notifier).ready;
    if (network == null) {
      state = state.copyWith(loading: false);
      return;
    }
    final List<StoredCheck> stored = await _ref.read(appDatabaseProvider).getLatestChecks(network.networkKey);
    final Map<String, AuditCheckModel> checks = <String, AuditCheckModel>{
      for (final StoredCheck item in stored.where((StoredCheck item) => item.category == 'router'))
        item.checkId: item.toAuditCheck(),
    };
    state = state.copyWith(loading: false, checks: checks, clearError: true);
  }

  Future<void> startBase(BuildContext context) => _start(context, credentials: false);

  Future<void> startCredentials(BuildContext context, {required bool confirmed}) {
    if (!confirmed) {
      state = state.copyWith(errorCode: 'EXPLICIT_CONFIRMATION_REQUIRED');
      return Future<void>.value();
    }
    return _start(context, credentials: true);
  }

  Future<void> _start(BuildContext context, {required bool credentials}) async {
    if (state.running) return;
    final NetworkDetails? network = await _ref.read(permissionCoordinatorProvider).prepareScan(context);
    if (network == null) return;
    final PlatformService platform = _ref.read(platformServiceProvider);
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final String id = platform.newScanId(credentials ? 'credentials' : 'router');
    await db.createScan(
      id: id,
      scannedAt: DateTime.now().millisecondsSinceEpoch,
      networkName: network.displaySsid,
      networkKey: network.networkKey,
      scanType: 'router',
      target: network.gatewayIp,
      summary: <String, dynamic>{'started': true, 'checkKind': credentials ? 'default_credentials' : 'base'},
    );
    _sessionChecks = <AuditCheckModel>[];
    _previousChecks = state.checks;
    _ref.read(currentNetworkProvider.notifier).setNetwork(network);
    state = state.copyWith(
      loading: false,
      running: true,
      mode: credentials ? 'credentials' : 'router',
      completed: 0,
      total: credentials ? 10 : 5,
      checks: credentials ? state.checks : const <String, AuditCheckModel>{},
      scanId: id,
      clearError: true,
    );
    try {
      if (credentials) {
        await platform.startDefaultCredentialCheck(id);
      } else {
        await platform.startRouterCheck(id);
      }
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      await db.finishScan(id, <String, dynamic>{'error': details.code ?? 'START_FAILED'});
      state = state.copyWith(
        running: false,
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
    if (event['scanId'] != state.scanId || event['kind'] != state.mode) return;
    _chain = _chain.then((_) => _handle(event)).catchError((Object error, StackTrace stack) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(running: false, errorCode: details.code, errorMessage: details.message);
    });
  }

  Future<void> _handle(Map<String, dynamic> event) async {
    final AppDatabase db = _ref.read(appDatabaseProvider);
    switch (event['event']) {
      case 'start':
        state = state.copyWith(total: asInt(event['total'], state.total));
      case 'progress':
        state = state.copyWith(completed: asInt(event['completed']), total: asInt(event['total'], state.total));
      case 'check':
        final AuditCheckModel check = AuditCheckModel.fromMap(channelMap(event['check']));
        _sessionChecks = <AuditCheckModel>[
          ..._sessionChecks.where((AuditCheckModel item) => item.id != check.id),
          check,
        ];
        state = state.copyWith(checks: <String, AuditCheckModel>{...state.checks, check.id: check});
      case 'complete':
        final String id = event['scanId'] as String;
        await db.saveChecks(id, 'router', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{
          'checkKind': state.mode,
          'checks': _sessionChecks.length,
          'durationMs': asInt(event['durationMs']),
          'cancelled': event['cancelled'] == true,
        });
        state = state.copyWith(
          running: false,
          checks: event['cancelled'] == true ? _previousChecks : state.checks,
          completed: event['cancelled'] == true ? state.completed : state.total,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
      case 'error':
        final String id = event['scanId'] as String;
        await db.saveChecks(id, 'router', _sessionChecks);
        await db.finishScan(id, <String, dynamic>{'error': event['code'] ?? 'SCAN_FAILED'});
        state = state.copyWith(
          running: false,
          checks: _previousChecks,
          errorCode: event['code'] as String?,
          errorMessage: event['message'] as String?,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }
}
