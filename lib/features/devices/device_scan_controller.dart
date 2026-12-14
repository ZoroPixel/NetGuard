import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/widgets/common.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';

class DeviceScanState {
  const DeviceScanState({
    this.loading = true,
    this.running = false,
    this.hasScanned = false,
    this.completed = 0,
    this.total = 0,
    this.devices = const <DeviceRecord>[],
    this.scanId,
    this.errorCode,
    this.errorMessage,
    this.networkKey,
  });

  final bool loading;
  final bool running;
  final bool hasScanned;
  final int completed;
  final int total;
  final List<DeviceRecord> devices;
  final String? scanId;
  final String? errorCode;
  final String? errorMessage;
  final String? networkKey;

  DeviceScanState copyWith({
    bool? loading,
    bool? running,
    bool? hasScanned,
    int? completed,
    int? total,
    List<DeviceRecord>? devices,
    String? scanId,
    String? errorCode,
    String? errorMessage,
    String? networkKey,
    bool clearError = false,
  }) =>
      DeviceScanState(
        loading: loading ?? this.loading,
        running: running ?? this.running,
        hasScanned: hasScanned ?? this.hasScanned,
        completed: completed ?? this.completed,
        total: total ?? this.total,
        devices: devices ?? this.devices,
        scanId: scanId ?? this.scanId,
        errorCode: clearError ? null : errorCode ?? this.errorCode,
        errorMessage: clearError ? null : errorMessage ?? this.errorMessage,
        networkKey: networkKey ?? this.networkKey,
      );
}

final StateNotifierProvider<DeviceScanController, DeviceScanState> deviceScanControllerProvider =
    StateNotifierProvider<DeviceScanController, DeviceScanState>(
  (Ref ref) => DeviceScanController(ref),
);

class DeviceScanController extends StateNotifier<DeviceScanState> {
  DeviceScanController(this._ref) : super(const DeviceScanState()) {
    _subscription = _ref.read(platformServiceProvider).scanEvents.listen(_enqueueEvent);
    _ref.onDispose(() => unawaited(_subscription.cancel()));
  }

  final Ref _ref;
  late final StreamSubscription<Map<String, dynamic>> _subscription;
  Future<void> _eventChain = Future<void>.value();
  NetworkDetails? _activeNetwork;
  bool _hadBaseline = false;
  final List<DeviceRecord> _newUntrusted = <DeviceRecord>[];

  Future<void> loadDevices() async {
    try {
      final NetworkDetails? network = await _ref.read(currentNetworkProvider.notifier).ready;
      if (network == null) {
        state = state.copyWith(loading: false, devices: <DeviceRecord>[]);
        return;
      }
      if (state.networkKey != network.networkKey) {
        state = state.copyWith(loading: true, networkKey: network.networkKey);
      }
      final AppDatabase db = _ref.read(appDatabaseProvider);
      final List<DeviceRecord> devices = await db.getDevices(network.networkKey);
      final List<DeviceRecord> enriched = <DeviceRecord>[];
      for (final DeviceRecord device in devices) {
        if (device.vendor == 'Unknown' && device.mac != null) {
          final String vendor = await _ref.read(ouiServiceProvider).vendorFor(device.mac);
          if (vendor != 'Unknown') {
            await db.updateDeviceVendor(device.id, vendor);
            enriched.add((await db.getDeviceById(device.id)) ?? device);
            continue;
          }
        }
        enriched.add(device);
      }
      state = state.copyWith(
        loading: false,
        devices: enriched,
        networkKey: network.networkKey,
        clearError: true,
      );
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(loading: false, errorCode: details.code, errorMessage: details.message);
    }
  }

  Future<void> start(BuildContext context) async {
    if (state.running) return;
    final AppSettings settings = _ref.read(settingsProvider);
    if (!settings.consentAccepted) {
      showAppSnackBar(context, context.tr('error.CONSENT_REQUIRED'), error: true);
      return;
    }
    final NetworkDetails? network =
        await _ref.read(permissionCoordinatorProvider).prepareScan(context);
    if (network == null || !context.mounted) return;
    final PlatformService platform = _ref.read(platformServiceProvider);
    final AppDatabase db = _ref.read(appDatabaseProvider);
    final String scanId = platform.newScanId('devices');
    final bool hadBaseline = await db.hasPriorDeviceScan(network.networkKey, scanId);
    await db.createScan(
      id: scanId,
      scannedAt: DateTime.now().millisecondsSinceEpoch,
      networkName: network.displaySsid,
      networkKey: network.networkKey,
      scanType: 'devices',
      summary: const <String, dynamic>{'started': true},
    );
    _activeNetwork = network;
    _hadBaseline = hadBaseline;
    _newUntrusted.clear();
    _ref.read(currentNetworkProvider.notifier).setNetwork(network);
    state = state.copyWith(
      loading: false,
      running: true,
      completed: 0,
      total: 0,
      scanId: scanId,
      networkKey: network.networkKey,
      clearError: true,
    );
    try {
      await platform.startDeviceScan(scanId);
    } catch (error) {
      final AppPlatformError details = describePlatformError(error);
      await db.finishScan(scanId, <String, dynamic>{'error': details.code ?? 'START_FAILED'});
      state = state.copyWith(running: false, errorCode: details.code, errorMessage: details.message);
    }
  }

  Future<void> cancel() async {
    final String? id = state.scanId;
    if (state.running && id != null) {
      await _ref.read(platformServiceProvider).cancelScan(id);
    }
  }

  void _enqueueEvent(Map<String, dynamic> event) {
    if (event['kind'] != 'devices' || event['scanId'] != state.scanId) return;
    _eventChain = _eventChain.then((_) => _handleEvent(event)).catchError((Object error, StackTrace stack) {
      final AppPlatformError details = describePlatformError(error);
      state = state.copyWith(running: false, errorCode: details.code, errorMessage: details.message);
    });
  }

  Future<void> _handleEvent(Map<String, dynamic> event) async {
    final String type = event['event'] as String? ?? '';
    final String scanId = event['scanId'] as String;
    final AppDatabase db = _ref.read(appDatabaseProvider);
    switch (type) {
      case 'start':
        state = state.copyWith(total: asInt(event['total']), completed: 0);
      case 'progress':
        state = state.copyWith(
          completed: asInt(event['completed']),
          total: asInt(event['total']),
        );
      case 'device':
        final NetworkDetails? network = _activeNetwork;
        if (network == null) return;
        DiscoveredDevice discovered = DiscoveredDevice.fromMap(channelMap(event['device']));
        if (discovered.vendor == 'Unknown' && discovered.mac != null) {
          final String vendor = await _ref.read(ouiServiceProvider).vendorFor(discovered.mac);
          discovered = discovered.copyWith(vendor: vendor);
        }
        final SaveDeviceOutcome outcome = await db.saveDiscoveredDevice(
          networkKey: network.networkKey,
          scanId: scanId,
          device: discovered,
          markAsNew: _hadBaseline,
        );
        if (outcome.isNew && !outcome.isTrusted && _hadBaseline) {
          if (_newUntrusted.every((DeviceRecord item) => item.ip != outcome.device.ip)) {
            _newUntrusted.add(outcome.device);
          }
        }
        final List<DeviceRecord> updated = List<DeviceRecord>.of(state.devices);
        final int index = updated.indexWhere((DeviceRecord item) => item.ip == outcome.device.ip);
        if (index >= 0) {
          updated[index] = outcome.device;
        } else {
          updated.add(outcome.device);
        }
        state = state.copyWith(devices: updated);
      case 'complete':
        final bool cancelled = event['cancelled'] == true;
        final int found = asInt(event['found'], state.devices.length);
        await db.finishScan(
          scanId,
          <String, dynamic>{
            'found': found,
            'durationMs': asInt(event['durationMs']),
            'cancelled': cancelled,
            'newUntrusted': _newUntrusted.length,
          },
          deviceCount: found,
        );
        final AppSettings settings = _ref.read(settingsProvider);
        if (_hadBaseline && _newUntrusted.isNotEmpty) {
          for (final DeviceRecord device in _newUntrusted) {
            await db.addAlert(
              networkKey: networkKeyOrActive(),
              deviceIp: device.ip,
              titleKey: 'alert.new_device',
              body: '${device.displayName} (${device.ip})',
            );
          }
          if (settings.notificationsEnabled && settings.newDeviceNotifications) {
            final bool arabic = settings.localeCode == 'ar';
            final String title = arabic ? 'انضم جهاز جديد إلى شبكتك' : 'New device joined your network';
            final String body = _newUntrusted.length == 1
                ? '${_newUntrusted.first.displayName} (${_newUntrusted.first.ip})'
                : arabic
                    ? 'انضم ${_newUntrusted.length} أجهزة جديدة غير موثوقة إلى شبكتك'
                    : '${_newUntrusted.length} new untrusted devices joined your network';
            await _ref.read(notificationServiceProvider).showNewDevices(
                  count: _newUntrusted.length,
                  title: title,
                  body: body,
                );
          }
        }
        state = state.copyWith(
          running: false,
          hasScanned: true,
          completed: cancelled ? state.completed : state.total,
        );
        await loadDevices();
        _ref.read(localDataRevisionProvider.notifier).state++;
      case 'error':
        final String? code = event['code'] as String?;
        await db.finishScan(scanId, <String, dynamic>{'error': code ?? 'SCAN_FAILED'});
        state = state.copyWith(
          running: false,
          hasScanned: true,
          errorCode: code,
          errorMessage: event['message'] as String?,
        );
        _ref.read(localDataRevisionProvider.notifier).state++;
    }
  }

  String networkKeyOrActive() => _activeNetwork?.networkKey ?? state.networkKey ?? '';
}
