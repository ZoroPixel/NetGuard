import 'dart:async';
import 'dart:math';

import 'package:flutter/services.dart';

import '../core/models/network_models.dart';

class AppPlatformError {
  const AppPlatformError(this.code, this.message);
  final String? code;
  final String message;
}

AppPlatformError describePlatformError(Object error) {
  if (error is PlatformException) {
    const Set<String> knownCodes = <String>{
      'CONSENT_REQUIRED', 'NO_WIFI', 'MOBILE_DATA_ONLY', 'VPN_ACTIVE',
      'VPN_ALREADY_ACTIVE', 'LOCATION_PERMISSION_REQUIRED',
      'NEARBY_PERMISSION_REQUIRED', 'LOCATION_OFF', 'PUBLIC_TARGET_REJECTED',
      'PUBLIC_NETWORK_REJECTED', 'FOREIGN_SUBNET_REJECTED', 'INVALID_TARGET',
      'GATEWAY_ONLY', 'SCAN_IN_PROGRESS', 'BACKGROUND_SCAN_BUSY',
      'INVALID_PORT_RANGE', 'INVALID_DOH_URL', 'VPN_PERMISSION_REQUIRED',
      'VPN_PERMISSION_REVOKED', 'TOO_MANY_RULES', 'GATEWAY_UNAVAILABLE',
      'UNSUPPORTED_SUBNET', 'EXPLICIT_CONFIRMATION_REQUIRED',
      'VPN_TUNNEL_CLOSED', 'VPN_REQUEST_BUSY', 'ACTIVITY_UNAVAILABLE',
      'CREDENTIAL_CHECK_BUSY', 'WIFI_UNAVAILABLE', 'DOH_FAILED',
      'ROUTER_HTTP_ERROR',
    };
    return AppPlatformError(
      knownCodes.contains(error.code) ? error.code : null,
      error.message ?? error.code,
    );
  }
  if (error is MissingPluginException) {
    return const AppPlatformError(null, 'NetGuard native Android plugins are unavailable on this platform.');
  }
  return AppPlatformError(null, error.toString());
}

class PlatformService {
  static const MethodChannel _scanner = MethodChannel('netguard/scanner');
  static const EventChannel _scanEventsChannel = EventChannel('netguard/scan_events');
  static const MethodChannel _wifi = MethodChannel('netguard/wifi');
  static const EventChannel _wifiEventsChannel = EventChannel('netguard/wifi_events');
  static const MethodChannel _protection = MethodChannel('netguard/protection');
  static const EventChannel _protectionEventsChannel = EventChannel('netguard/protection_events');
  static final Random _random = Random.secure();

  Stream<Map<String, dynamic>>? _scanEvents;
  Stream<Map<String, dynamic>>? _wifiEvents;
  Stream<Map<String, dynamic>>? _protectionEvents;
  int? _sdkInt;

  Stream<Map<String, dynamic>> get scanEvents => _scanEvents ??=
      _scanEventsChannel.receiveBroadcastStream().map(channelMap).asBroadcastStream();

  Stream<Map<String, dynamic>> get wifiEvents => _wifiEvents ??=
      _wifiEventsChannel.receiveBroadcastStream().map(channelMap).asBroadcastStream();

  Stream<Map<String, dynamic>> get protectionEvents => _protectionEvents ??=
      _protectionEventsChannel.receiveBroadcastStream().map(channelMap).asBroadcastStream();

  String newScanId(String prefix) =>
      '${prefix}_${DateTime.now().microsecondsSinceEpoch}_${_random.nextInt(1 << 32)}';

  Future<int> androidSdk() async {
    if (_sdkInt != null) return _sdkInt!;
    final Map<dynamic, dynamic>? value = await _wifi.invokeMapMethod<dynamic, dynamic>('getAndroidInfo');
    _sdkInt = asInt(value?['sdkInt'], 34);
    return _sdkInt!;
  }

  Future<void> configureSafety({
    required bool consentAccepted,
    required int concurrency,
    required int timeoutMs,
    required String languageCode,
  }) =>
      _scanner.invokeMethod<void>('configureSafety', <String, dynamic>{
        'consentAccepted': consentAccepted,
        'concurrency': concurrency,
        'timeoutMs': timeoutMs,
        'languageCode': languageCode,
      });

  Future<NetworkDetails> getCurrentNetwork() async {
    final Map<dynamic, dynamic>? result =
        await _wifi.invokeMapMethod<dynamic, dynamic>('getCurrentNetwork');
    return NetworkDetails.fromMap(result ?? <dynamic, dynamic>{});
  }

  Future<NetworkDetails> preflightScan() async {
    final Map<dynamic, dynamic>? result =
        await _wifi.invokeMapMethod<dynamic, dynamic>('preflightScan');
    return NetworkDetails.fromMap(result ?? <dynamic, dynamic>{});
  }

  Future<void> openLocationSettings() => _wifi.invokeMethod<void>('openLocationSettings');

  Future<String> startDeviceScan(String scanId) async =>
      await _scanner.invokeMethod<String>('startDeviceScan', <String, dynamic>{'scanId': scanId}) ?? scanId;

  Future<String> startPortScan({
    required String scanId,
    required String targetIp,
    required String mode,
    int? startPort,
    int? endPort,
  }) async =>
      await _scanner.invokeMethod<String>('startPortScan', <String, dynamic>{
            'scanId': scanId,
            'targetIp': targetIp,
            'mode': mode,
            if (startPort != null) 'startPort': startPort,
            if (endPort != null) 'endPort': endPort,
          }) ??
          scanId;

  Future<String> startRouterCheck(String scanId) async =>
      await _scanner.invokeMethod<String>('startRouterCheck', <String, dynamic>{'scanId': scanId}) ?? scanId;

  Future<String> startDefaultCredentialCheck(String scanId) async =>
      await _scanner.invokeMethod<String>('startDefaultCredentialCheck', <String, dynamic>{
            'scanId': scanId,
            'confirmation': 'OWNER_CONFIRMED',
          }) ??
          scanId;

  Future<String> startDnsAudit(String scanId) async =>
      await _scanner.invokeMethod<String>('startDnsAudit', <String, dynamic>{'scanId': scanId}) ?? scanId;

  Future<void> cancelScan(String scanId) =>
      _scanner.invokeMethod<void>('cancelScan', <String, dynamic>{'scanId': scanId});

  Future<String> startWifiAudit(String scanId) async =>
      await _wifi.invokeMethod<String>('startWifiAudit', <String, dynamic>{'scanId': scanId}) ?? scanId;

  Future<void> cancelWifiAudit(String scanId) =>
      _wifi.invokeMethod<void>('cancelWifiAudit', <String, dynamic>{'scanId': scanId});

  Future<void> setBackgroundMonitoring({
    required bool enabled,
    required bool notifications,
    required String databasePath,
    required String languageCode,
  }) =>
      _scanner.invokeMethod<void>('setBackgroundMonitoring', <String, dynamic>{
        'enabled': enabled,
        'notifications': notifications,
        'databasePath': databasePath,
        'languageCode': languageCode,
      });

  Future<void> clearNativeData() => _scanner.invokeMethod<void>('clearNativeData');

  Future<Map<String, dynamic>> protectionStatus() async =>
      channelMap(await _protection.invokeMethod<dynamic>('getStatus'));

  Future<bool> prepareVpn() async {
    final Map<String, dynamic> result =
        channelMap(await _protection.invokeMethod<dynamic>('prepareVpn'));
    return result['prepared'] == true;
  }

  Future<void> updateFilterConfig({
    required String upstreamId,
    required String? customDohUrl,
    required Set<String> blockedDomains,
    required Set<String> allowlistDomains,
    required String languageCode,
  }) =>
      _protection.invokeMethod<void>('updateFilterConfig', <String, dynamic>{
        'upstreamId': upstreamId,
        'customDohUrl': customDohUrl,
        'blockedDomains': blockedDomains.toList(),
        'allowlistDomains': allowlistDomains.toList(),
        'languageCode': languageCode,
      });

  Future<void> startVpn() => _protection.invokeMethod<void>('startVpn');
  Future<void> stopVpn() => _protection.invokeMethod<void>('stopVpn');
  Future<void> acknowledgeBlockedBatch(String batchId) =>
      _protection.invokeMethod<void>('ackBlockedBatch', <String, dynamic>{'batchId': batchId});
  Future<void> resetBlockedCounter() => _protection.invokeMethod<void>('resetBlockedCounter');
  Future<void> clearProtectionData() => _protection.invokeMethod<void>('clearProtectionData');
  Future<void> openVpnSettings() => _protection.invokeMethod<void>('openVpnSettings');
}
