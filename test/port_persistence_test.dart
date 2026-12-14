import 'dart:ffi';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:flutter_test/flutter_test.dart';
import 'package:netguard/core/db/app_database.dart';
import 'package:netguard/core/models/database_models.dart';
import 'package:netguard/core/models/network_models.dart';
import 'package:sqlite3/open.dart';

DynamicLibrary _openLinuxSqlite() {
  // Linux runtime packages ship the versioned SONAME; libsqlite3-dev adds the
  // unversioned symlink that package:sqlite3 otherwise looks for.
  try {
    return DynamicLibrary.open('libsqlite3.so.0');
  } on ArgumentError {
    return DynamicLibrary.open('libsqlite3.so');
  }
}

Future<AppDatabase> _openTestDatabase() async {
  final AppDatabase db = await AppDatabase.memoryForTesting();
  addTearDown(db.close);
  return db;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  open.overrideFor(OperatingSystem.linux, _openLinuxSqlite);

  test('completePortScan atomically saves results, target snapshot, and summary', () async {
    final AppDatabase db = await _openTestDatabase();
    const String scanId = 'ports_complete';
    const String networkKey = 'test-network';
    const String target = '192.168.1.50';
    final int startedAt = DateTime.now().millisecondsSinceEpoch;
    await db.createScan(
      id: scanId,
      scannedAt: startedAt,
      networkName: 'Test LAN',
      networkKey: networkKey,
      scanType: 'ports',
      target: target,
      summary: const <String, dynamic>{'started': true, 'mode': 'quick'},
    );

    const PortResult ssh = PortResult(
      port: 22,
      service: 'SSH',
      risk: 'medium',
      banner: 'SSH-2.0-OpenSSH_9.6',
      product: 'OpenSSH',
      version: '9.6',
    );
    await db.completePortScan(
      scanId: scanId,
      networkKey: networkKey,
      ip: target,
      results: const <PortResult>[ssh],
      scannedAt: startedAt,
      summary: const <String, dynamic>{
        'found': 1,
        'cancelled': false,
        'mode': 'quick',
        'scannedPorts': <int>[22, 80],
      },
      scannedPorts: const <int>[22, 80],
    );

    final ScanDetailsBundle details = await db.getScanDetails(scanId);
    expect(details.scan.summary['started'], isNull);
    expect(details.scan.summary['found'], 1);
    expect(details.scan.deviceCount, 1);
    expect(details.ports, hasLength(1));
    expect(details.ports.single.port, 22);
    expect(details.ports.single.product, 'OpenSSH');
    expect(details.devices.single.ip, target);
    expect(details.devices.single.openPorts, <int>[22]);
  });

  test('port completion removes only retested closed ports from a known device', () async {
    final AppDatabase db = await _openTestDatabase();
    const String networkKey = 'test-network';
    const String target = '192.168.1.50';
    const int now = 1700000000000;
    await db.createScan(
      id: 'devices_seed',
      scannedAt: now,
      networkName: 'Test LAN',
      networkKey: networkKey,
      scanType: 'devices',
    );
    const DiscoveredDevice discovered = DiscoveredDevice(
      ip: target,
      hostname: 'owner-device',
      vendor: 'Test Vendor',
      openPorts: <int>[22, 80, 443],
      services: <DeviceService>[],
      deviceType: 'pc',
      isGateway: false,
      isThisDevice: false,
    );
    await db.saveDiscoveredDevice(
      networkKey: networkKey,
      scanId: 'devices_seed',
      device: discovered,
      markAsNew: false,
    );

    await db.createScan(
      id: 'ports_merge',
      scannedAt: now + 1000,
      networkName: 'Test LAN',
      networkKey: networkKey,
      scanType: 'ports',
      target: target,
    );
    await db.completePortScan(
      scanId: 'ports_merge',
      networkKey: networkKey,
      ip: target,
      results: const <PortResult>[
        PortResult(port: 22, service: 'SSH', risk: 'medium'),
      ],
      scannedAt: now + 1000,
      summary: const <String, dynamic>{'found': 1, 'cancelled': false},
      scannedPorts: const <int>[22, 80],
    );

    final DeviceRecord? known = await db.getDeviceByIp(networkKey, target);
    expect(known, isNotNull);
    // 80 was retested and closed; 443 was not part of this scan and must be preserved.
    expect(known!.openPorts, <int>[22, 443]);
    expect(known.hostname, 'owner-device');
    final ScanDetailsBundle details = await db.getScanDetails('ports_merge');
    expect(details.devices.single.vendor, 'Test Vendor');
    expect(details.devices.single.openPorts, <int>[22]);
  });
}
