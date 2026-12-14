import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/l10n/app_localizations.dart';
import '../../core/models/network_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/utils/domain_utils.dart';
import '../../core/widgets/common.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';

class PortScanState {
  const PortScanState({
    this.running = false,
    this.hasResult = false,
    this.cancelled = false,
    this.completed = 0,
    this.total = 0,
    this.results = const <PortResult>[],
    this.completionToken = 0,
    this.scanId,
    this.target,
    this.mode = 'quick',
    this.errorCode,
    this.errorMessage,
  });

  final bool running;
  final bool hasResult;
  final bool cancelled;
  final int completed;
  final int total;
  final List<PortResult> results;
  final int completionToken;
  final String? scanId;
  final String? target;
  final String mode;
  final String? errorCode;
  final String? errorMessage;

  PortScanState copyWith({
    bool? running,
    bool? hasResult,
    bool? cancelled,
    int? completed,
    int? total,
    List<PortResult>? results,
    int? completionToken,
    String? scanId,
    String? target,
    String? mode,
    String? errorCode,
    String? errorMessage,
    bool clearError = false,
  }) =>
      PortScanState(
        running: running ?? this.running,
        hasResult: hasResult ?? this.hasResult,
        cancelled: cancelled ?? this.cancelled,
        completed: completed ?? this.completed,
        total: total ?? this.total,
        results: results ?? this.results,
        completionToken: completionToken ?? this.completionToken,
        scanId: scanId ?? this.scanId,
        target: target ?? this.target,
        mode: mode ?? this.mode,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
      );
}

final StateNotifierProvider<PortScanController, PortScanState> portScanControllerProvider =
    StateNotifierProvider<PortScanController, PortScanState>((Ref ref) => PortScanController(ref));

class PortScanController extends StateNotifier<PortScanState> {
  PortScanController(this._ref) : super(const PortScanState()) {
    _subscription = _ref.read(platformServiceProvider).scanEvents.listen(_enqueue);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _chain = Future<void>.value();
  NetworkDetails? _network;
  PortScanState? _previousState;
  int _startedAt = 0;

  void clear({String? target}) {
    if (!state.running) state = PortScanState(target: target);
  }

  void _logFailure(String stage, Object error, [StackTrace? stackTrace]) {
    if (!kDebugMode) return;
    debugPrint('NetGuard port scan $stage: $error');
    if (stackTrace != null) debugPrint(stackTrace.toString());
  }

  Future<void> start({
    required BuildContext context,
    required String target,
    required String mode,
    int? startPort,
    int? endPort,
  }) async {
    if (state.running) return;
    final String cleanTarget = target.trim();
    if (!looksLikePrivateIpv4(cleanTarget)) {
      final bool numericPublic = RegExp(r'^(?:\d{1,3}\.){3}\d{1,3}$').hasMatch(cleanTarget);
      state = state.copyWith(
        errorCode: numericPublic ? 'PUBLIC_TARGET_REJECTED' : 'INVALID_TARGET',
        clearError: false,
      );
      return;
    }
    if (mode == 'custom') {
      final int first = startPort ?? -1;
      final int last = endPort ?? -1;
      if (first < 1 || last > 65535 || first > last) {
        state = state.copyWith(errorCode: 'INVALID_PORT_RANGE');
        return;
      }
    }
    final AppSettings settings = _ref.read(settingsProvider);
    if (!settings.consentAccepted) {
      if (context.mounted) showAppSnackBar(context, context.tr('error.CONSENT_REQUIRED'), error: true);
      return;
    }
    final NetworkDetails? network = await _ref.read(permissionCoordinatorProvider).prepareScan(context);
    if (network == null) return;
    final PlatformService platform = _ref.read(platformServiceProvider);
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final String id = platform.newScanId('ports');
    _network = network;
    _startedAt = DateTime.now().millisecondsSinceEpoch;
    await db.createScan(
      id: id,
      scannedAt: _startedAt,
      networkName: network.displaySsid,
      networkKey: network.networkKey,
      scanType: 'ports',
      target: cleanTarget,
      summary: <String, dynamic>{
        'started': true,
        'mode': mode,
        if (mode == 'custom') 'range': <int>[startPort ?? 1, endPort ?? 1024],
      },
    );
    _previousState = state.target == cleanTarget ? state : null;
    _ref.read(currentNetworkProvider.notifier).setNetwork(network);
    state = PortScanState(
      running: true,
      scanId: id,
      target: cleanTarget,
      mode: mode,
      total: mode == 'quick' ? 100 : mode == 'standard' ? 1000 : (endPort! - startPort! + 1),
    );
    try {
      await platform.startPortScan(
        scanId: id,
        targetIp: cleanTarget,
        mode: mode,
        startPort: startPort,
        endPort: endPort,
      );
    } catch (error, stackTrace) {
      _logFailure('start failed', error, stackTrace);
      final AppPlatformError details = describePlatformError(error);
      await db.finishScan(id, <String, dynamic>{'error': details.code ?? 'START_FAILED'});
      final PortScanState? previous = _previousState;
      state = (previous ?? PortScanState(scanId: id, target: cleanTarget, mode: mode)).copyWith(
        running: false,
        errorCode: details.code,
        errorMessage: details.message,
      );
      _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }

  Future<void> cancel() async {
    final String? id = state.scanId;
    if (state.running && id != null) {
      state = state.copyWith(cancelled: true);
      await _ref.read(platformServiceProvider).cancelScan(id);
    }
  }

  void _enqueue(Map<String, dynamic> event) {
    if (event['kind'] != 'ports' || event['scanId'] != state.scanId) return;
    _chain = _chain.then((_) => _handle(event)).catchError((Object error, StackTrace stack) {
      _logFailure('event/persistence failed', error, stack);
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(running: false, errorCode: details.code, errorMessage: details.message);
    });
  }

  Future<void> _handle(Map<String, dynamic> event) async {
    final String type = event['event'] as String? ?? '';
    switch (type) {
      case 'start':
        state = state.copyWith(total: asInt(event['total']), completed: 0);
      case 'progress':
        state = state.copyWith(completed: asInt(event['completed']), total: asInt(event['total']));
      case 'port':
        final PortResult result = PortResult.fromMap(channelMap(event['result']));
        final List<PortResult> updated = List<PortResult>.of(state.results)
          ..removeWhere((PortResult item) => item.port == result.port)
          ..add(result)
          ..sort((PortResult a, PortResult b) => a.port.compareTo(b.port));
        state = state.copyWith(results: updated);
      case 'complete':
        final bool wasCancelled = event['cancelled'] == true;
        final List<int>? scannedPorts = !wasCancelled && event['scannedPorts'] is List
            ? (event['scannedPorts'] as List<dynamic>).map(asInt).where((int port) => port > 0).toList()
            : null;
        await _persist(<String, dynamic>{
          'found': state.results.length,
          'durationMs': asInt(event['durationMs']),
          'cancelled': wasCancelled,
          'mode': state.mode,
          if (scannedPorts != null) 'scannedPorts': scannedPorts,
        }, scannedPorts: scannedPorts);
        final PortScanState? previous = wasCancelled && state.results.isEmpty ? _previousState : null;
        state = state.copyWith(
          running: false,
          hasResult: wasCancelled ? state.results.isNotEmpty || previous?.hasResult == true : true,
          results: previous?.results ?? state.results,
          cancelled: wasCancelled,
          completed: wasCancelled ? state.completed : state.total,
          completionToken: state.completionToken + 1,
        );
      case 'error':
        final String? code = event['code'] as String?;
        _logFailure('native scan failed [${code ?? 'SCAN_FAILED'}]', event['message'] ?? 'No native error message');
        await _persist(<String, dynamic>{'error': code ?? 'SCAN_FAILED', 'found': state.results.length});
        final PortScanState? previous = state.results.isEmpty ? _previousState : null;
        state = state.copyWith(
          running: false,
          hasResult: state.results.isNotEmpty || previous?.hasResult == true,
          results: state.results.isNotEmpty ? state.results : previous?.results ?? const <PortResult>[],
          errorCode: code,
          errorMessage: event['message'] as String?,
          completionToken: state.completionToken + 1,
        );
    }
  }

  Future<void> _persist(Map<String, dynamic> summary, {List<int>? scannedPorts}) async {
    final NetworkDetails? network = _network;
    final String? id = state.scanId;
    final String? target = state.target;
    if (network == null || id == null || target == null) return;
    final AppDatabase db = _ref.read(appDatabaseProvider);
    await db.completePortScan(
      scanId: id,
      networkKey: network.networkKey,
      ip: target,
      results: state.results,
      scannedAt: _startedAt,
      summary: summary,
      scannedPorts: scannedPorts,
    );
    _ref.read(localDataRevisionProvider.notifier).state++;
  }
}
