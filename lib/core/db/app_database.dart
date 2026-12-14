import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../models/database_models.dart';
import '../models/network_models.dart';

class SaveDeviceOutcome {
  const SaveDeviceOutcome({
    required this.isNew,
    required this.isTrusted,
    required this.device,
  });

  final bool isNew;
  final bool isTrusted;
  final DeviceRecord device;
}

/// Drift SQLite storage with a checked-in schema, requiring no build_runner step.
class AppDatabase extends GeneratedDatabase {
  AppDatabase._(this.filePath, super.executor);

  final String filePath;
  Future<void> _queueTail = Future<void>.value();

  @override
  int get schemaVersion => 3;

  // The schema is deliberately maintained as checked-in SQL below, without build_runner.
  @override
  Iterable<TableInfo> get allTables => const <TableInfo>[];

  @override
  MigrationStrategy get migration => MigrationStrategy(
        onCreate: (_) => _createSchema(),
        onUpgrade: (_, from, to) => _upgradeSchema(from),
      );

  static Future<AppDatabase> open() async {
    final Directory directory = await getApplicationSupportDirectory();
    await directory.create(recursive: true);
    final String path = p.join(directory.path, 'netguard.sqlite');
    final QueryExecutor executor = LazyDatabase(
      () => NativeDatabase.createInBackground(
        File(path),
        setup: (database) {
          database.execute('PRAGMA busy_timeout = 5000');
          database.execute('PRAGMA foreign_keys = ON');
        },
      ),
    );
    final AppDatabase database = AppDatabase._(path, executor);
    await database.initialize();
    return database;
  }

  @visibleForTesting
  static Future<AppDatabase> memoryForTesting() async {
    final AppDatabase database = AppDatabase._(
      ':memory:',
      NativeDatabase.memory(
        setup: (native) {
          native.execute('PRAGMA foreign_keys = ON');
        },
      ),
    );
    await database.initialize();
    return database;
  }

  Future<void> initialize() async {
    // Going through GeneratedDatabase opens the executor and runs pending migrations first.
    await customSelect('SELECT 1').get();
    // Scanner jobs live in the app process; a started row surviving process startup was interrupted.
    await _execute(
      '''UPDATE scans SET summary = '{"error":"SCAN_INTERRUPTED"}'
        WHERE summary LIKE '%"started":true%' ''',
    );
  }

  @override
  Future<void> close() => _serialized<void>(() => super.close());

  Future<void> _createSchema() async {
    const List<String> statements = <String>[
      '''CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        scanned_at INTEGER NOT NULL,
        network_name TEXT NOT NULL,
        network_key TEXT NOT NULL,
        scan_type TEXT NOT NULL,
        target TEXT,
        summary TEXT NOT NULL DEFAULT '{}',
        device_count INTEGER NOT NULL DEFAULT 0
      )''',
      '''CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        network_key TEXT NOT NULL,
        ip TEXT NOT NULL,
        mac TEXT,
        hostname TEXT,
        custom_name TEXT,
        vendor TEXT NOT NULL DEFAULT 'Unknown',
        device_type TEXT NOT NULL DEFAULT 'unknown',
        is_trusted INTEGER NOT NULL DEFAULT 0,
        is_new INTEGER NOT NULL DEFAULT 1,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        open_ports TEXT NOT NULL DEFAULT '[]',
        services TEXT NOT NULL DEFAULT '[]',
        UNIQUE(network_key, ip)
      )''',
      '''CREATE TABLE IF NOT EXISTS scan_devices (
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        ip TEXT NOT NULL,
        hostname TEXT,
        vendor TEXT NOT NULL DEFAULT 'Unknown',
        device_type TEXT NOT NULL DEFAULT 'unknown',
        open_ports_json TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY(scan_id, ip)
      )''',
      '''CREATE TABLE IF NOT EXISTS port_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        ip TEXT NOT NULL,
        port INTEGER NOT NULL,
        service TEXT NOT NULL,
        risk TEXT NOT NULL,
        banner TEXT,
        product TEXT,
        version TEXT,
        scanned_at INTEGER NOT NULL
      )''',
      '''CREATE TABLE IF NOT EXISTS check_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        category TEXT NOT NULL,
        check_id TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL
      )''',
      '''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at INTEGER NOT NULL,
        network_key TEXT NOT NULL,
        device_ip TEXT,
        title_key TEXT NOT NULL,
        body TEXT NOT NULL,
        is_read INTEGER NOT NULL DEFAULT 0
      )''',
      '''CREATE TABLE IF NOT EXISTS blocked_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL,
        blocked_at INTEGER NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 1
      )''',
      '''CREATE TABLE IF NOT EXISTS blocked_batches (
        batch_id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL
      )''',
      '''CREATE TABLE IF NOT EXISTS filter_rules (
        domain TEXT PRIMARY KEY,
        rule_type TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )''',
      '''CREATE TABLE IF NOT EXISTS cve_cache (
        cache_key TEXT PRIMARY KEY,
        service TEXT NOT NULL,
        version TEXT NOT NULL,
        response_json TEXT NOT NULL,
        fetched_at INTEGER NOT NULL
      )''',
      '''CREATE TABLE IF NOT EXISTS blocklist_entries (
        domain TEXT NOT NULL,
        source TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY(source, domain)
      )''',
      '''CREATE TABLE IF NOT EXISTS blocklist_meta (
        url TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0,
        domain_count INTEGER NOT NULL DEFAULT 0,
        last_error TEXT
      )''',
      'CREATE INDEX IF NOT EXISTS idx_scans_network_time ON scans(network_key, scanned_at DESC)',
      'CREATE INDEX IF NOT EXISTS idx_devices_network ON devices(network_key, last_seen DESC)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(created_at DESC)',
      'CREATE INDEX IF NOT EXISTS idx_blocked_time ON blocked_domains(blocked_at DESC)',
      'CREATE INDEX IF NOT EXISTS idx_blocklist_domain ON blocklist_entries(domain)',
    ];
    for (final String statement in statements) {
      await customStatement(statement);
    }
    // Bring a fresh database through the same later steps as an upgraded v1 database.
    // Drift persists PRAGMA user_version = schemaVersion after all steps succeed.
    await _upgradeSchema(1);
  }

  Future<void> _upgradeSchema(int from) async {
    if (from < 2) {
      await customStatement('''CREATE TABLE IF NOT EXISTS blocked_batches (
        batch_id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL
      )''');
    }
    if (from < 3) {
      await customStatement(
        'CREATE INDEX IF NOT EXISTS idx_port_results_scan ON port_results(scan_id, port)',
      );
      await customStatement(
        'CREATE INDEX IF NOT EXISTS idx_check_results_scan ON check_results(scan_id, check_id)',
      );
      await customStatement(
        'CREATE INDEX IF NOT EXISTS idx_check_results_latest ON check_results(check_id, id DESC)',
      );
    }
  }

  static const Object _databaseZoneKey = #netguardDatabaseOperation;

  /// Serializes whole async operations, not just individual SQLite statements. The zone marker
  /// makes calls inside an active transaction reentrant instead of waiting on their own lock.
  Future<T> _serialized<T>(Future<T> Function() operation) async {
    if (Zone.current[_databaseZoneKey] == true) return operation();
    final Future<void> previous = _queueTail;
    final Completer<void> release = Completer<void>();
    _queueTail = previous.then((_) => release.future);
    await previous;
    try {
      return await runZoned<Future<T>>(
        operation,
        zoneValues: <Object, Object?>{_databaseZoneKey: true},
      );
    } finally {
      release.complete();
    }
  }

  /// Uses Drift's transaction zone so nested reads/writes stay on the transaction executor.
  /// [_serialized] still makes the whole operation reentrant and exclusive within this instance.
  Future<T> _transaction<T>(Future<T> Function() body) =>
      _serialized<T>(() => transaction<T>(body));

  Future<List<QueryRow>> _select(
    String sql, [
    List<Variable<Object>> variables = const <Variable<Object>>[],
  ]) =>
      _serialized<List<QueryRow>>(() => customSelect(sql, variables: variables).get());

  Future<int> _execute(
    String sql, [
    List<Variable<Object>> variables = const <Variable<Object>>[],
  ]) =>
      _serialized<int>(() => customUpdate(sql, variables: variables));

  Future<String> resolveNetworkKey(NetworkDetails network) async {
    final String legacyPrefix = '${network.gatewayIp}/${network.prefixLength}';
    final String legacyScanPrefix = '${network.gatewayIp}/${network.scanPrefixLength}';
    if (network.metadataLimited) {
      // Limited Wi-Fi metadata cannot distinguish two routers that reuse 192.168.1.1/24.
      // Attach history only when the complete key space has exactly one candidate.
      final List<QueryRow> rows = await _select(
        '''SELECT DISTINCT network_key FROM (
          SELECT network_key FROM scans UNION SELECT network_key FROM devices
        ) AS known_networks
        WHERE network_key LIKE ? OR network_key IN (?, ?) LIMIT 2''',
        <Variable<Object>>[
          Variable.withString('%|$legacyPrefix'),
          Variable.withString(legacyPrefix),
          Variable.withString(legacyScanPrefix),
        ],
      );
      return rows.length == 1
          ? rows.first.data['network_key'] as String? ?? network.networkKey
          : network.networkKey;
    }
    // Read-only compatibility for pre-SSID/BSSID keys: continue using one exact legacy key
    // only while no canonical record exists. Never merge two potentially different networks.
    final List<QueryRow> canonical = await _select(
      '''SELECT 1 FROM (
        SELECT network_key FROM scans UNION SELECT network_key FROM devices
      ) AS known_networks WHERE network_key = ? LIMIT 1''',
      <Variable<Object>>[Variable.withString(network.networkKey)],
    );
    if (canonical.isNotEmpty) return network.networkKey;
    final List<QueryRow> legacy = await _select(
      '''SELECT DISTINCT network_key FROM (
        SELECT network_key FROM scans UNION SELECT network_key FROM devices
      ) AS known_networks WHERE network_key IN (?, ?) LIMIT 2''',
      <Variable<Object>>[Variable.withString(legacyPrefix), Variable.withString(legacyScanPrefix)],
    );
    return legacy.length == 1
        ? legacy.first.data['network_key'] as String? ?? network.networkKey
        : network.networkKey;
  }

  Future<bool> hasPriorDeviceScan(String networkKey, String excludingScanId) async {
    final List<QueryRow> rows = await _select(
      '''SELECT COUNT(*) AS count FROM scans
        WHERE network_key = ? AND scan_type = 'devices' AND id != ?
          AND summary NOT LIKE '%"started":true%'
          AND summary NOT LIKE '%"cancelled":true%'
          AND summary NOT LIKE '%"error":%' ''',
      <Variable<Object>>[Variable.withString(networkKey), Variable.withString(excludingScanId)],
    );
    return asInt(rows.first.data['count']) > 0;
  }

  Future<void> createScan({
    required String id,
    required int scannedAt,
    required String networkName,
    required String networkKey,
    required String scanType,
    String? target,
    Map<String, dynamic> summary = const <String, dynamic>{},
  }) async {
    await _execute(
      '''INSERT INTO scans
        (id, scanned_at, network_name, network_key, scan_type, target, summary, device_count)
        VALUES (?, ?, ?, ?, ?, NULLIF(?, ''), ?, 0)''',
      <Variable<Object>>[
        Variable.withString(id),
        Variable.withInt(scannedAt),
        Variable.withString(networkName),
        Variable.withString(networkKey),
        Variable.withString(scanType),
        Variable.withString(target ?? ''),
        Variable.withString(jsonEncode(summary)),
      ],
    );
  }

  Future<void> finishScan(
    String scanId,
    Map<String, dynamic> summary, {
    int deviceCount = 0,
  }) async {
    await _execute(
      'UPDATE scans SET summary = ?, device_count = ? WHERE id = ?',
      <Variable<Object>>[
        Variable.withString(jsonEncode(summary)),
        Variable.withInt(deviceCount),
        Variable.withString(scanId),
      ],
    );
  }

  Future<List<ScanRecord>> getScans({String? networkKey, String? scanType, int limit = 200}) async {
    final List<String> where = <String>[];
    final List<Variable<Object>> variables = <Variable<Object>>[];
    if (networkKey != null) {
      where.add('network_key = ?');
      variables.add(Variable.withString(networkKey));
    }
    if (scanType != null) {
      where.add('scan_type = ?');
      variables.add(Variable.withString(scanType));
    }
    final String clause = where.isEmpty ? '' : 'WHERE ${where.join(' AND ')}';
    variables.add(Variable.withInt(limit.clamp(1, 1000).toInt()));
    final List<QueryRow> rows = await _select(
      'SELECT * FROM scans $clause ORDER BY scanned_at DESC LIMIT ?',
      variables,
    );
    return rows.map((QueryRow row) => ScanRecord.fromRow(row.data)).toList();
  }

  Future<ScanRecord?> getScan(String id) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM scans WHERE id = ?',
      <Variable<Object>>[Variable.withString(id)],
    );
    return rows.isEmpty ? null : ScanRecord.fromRow(rows.first.data);
  }

  Future<void> deleteScan(String id) => _transaction<void>(() async {
        await _execute('DELETE FROM scan_devices WHERE scan_id = ?', <Variable<Object>>[Variable.withString(id)]);
        await _execute('DELETE FROM port_results WHERE scan_id = ?', <Variable<Object>>[Variable.withString(id)]);
        await _execute('DELETE FROM check_results WHERE scan_id = ?', <Variable<Object>>[Variable.withString(id)]);
        await _execute('DELETE FROM scans WHERE id = ?', <Variable<Object>>[Variable.withString(id)]);
      });

  Future<SaveDeviceOutcome> saveDiscoveredDevice({
    required String networkKey,
    required String scanId,
    required DiscoveredDevice device,
    required bool markAsNew,
  }) =>
      _transaction<SaveDeviceOutcome>(() async {
    final int now = DateTime.now().millisecondsSinceEpoch;
    final List<QueryRow> existing = await _select(
      'SELECT is_trusted, open_ports, services FROM devices WHERE network_key = ? AND ip = ?',
      <Variable<Object>>[Variable.withString(networkKey), Variable.withString(device.ip)],
    );
    final bool isNew = existing.isEmpty;
    final bool trusted = !isNew && asInt(existing.first.data['is_trusted']) == 1;
    final Set<int> summaryPorts = device.openPorts.toSet();
    if (!isNew) {
      try {
        summaryPorts.addAll(
          (jsonDecode(existing.first.data['open_ports'] as String? ?? '[]') as List<dynamic>)
              .map(asInt)
              .where((int port) => port > 0),
        );
      } catch (_) {
        // A malformed legacy summary is replaced by fresh discovery evidence.
      }
    }
    final List<int> mergedSummaryPorts = summaryPorts.toList()..sort();
    final Map<String, DeviceService> mergedServices = <String, DeviceService>{};
    for (final DeviceService service in device.services) {
      mergedServices['${service.source}|${service.port}|${service.service}'] = service;
    }
    if (!isNew) {
      try {
        final List<dynamic> stored = jsonDecode(existing.first.data['services'] as String? ?? '[]') as List<dynamic>;
        for (final dynamic item in stored.whereType<Map<dynamic, dynamic>>()) {
          final DeviceService service = DeviceService.fromMap(item);
          mergedServices.putIfAbsent(
            '${service.source}|${service.port}|${service.service}',
            () => service,
          );
        }
      } catch (_) {
        // Fresh discovery replaces only a malformed legacy services value.
      }
    }
    final List<Map<String, dynamic>> serviceJson = mergedServices.values
        .take(80)
        .map((DeviceService service) => service.toJson())
        .toList();
    await _execute(
      '''INSERT INTO devices (
        network_key, ip, mac, hostname, custom_name, vendor, device_type,
        is_trusted, is_new, first_seen, last_seen, open_ports, services
      ) VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), NULL, ?, ?, 0, ?, ?, ?, ?, ?)
      ON CONFLICT(network_key, ip) DO UPDATE SET
        mac = COALESCE(NULLIF(excluded.mac, ''), devices.mac),
        hostname = COALESCE(NULLIF(excluded.hostname, ''), devices.hostname),
        vendor = CASE WHEN excluded.vendor = 'Unknown' THEN devices.vendor ELSE excluded.vendor END,
        device_type = CASE WHEN excluded.device_type = 'unknown' THEN devices.device_type ELSE excluded.device_type END,
        last_seen = excluded.last_seen,
        open_ports = excluded.open_ports,
        services = excluded.services''',
      <Variable<Object>>[
        Variable.withString(networkKey),
        Variable.withString(device.ip),
        Variable.withString(device.mac ?? ''),
        Variable.withString(device.hostname ?? ''),
        Variable.withString(device.vendor),
        Variable.withString(device.deviceType),
        Variable.withInt(markAsNew ? 1 : 0),
        Variable.withInt(now),
        Variable.withInt(now),
        Variable.withString(jsonEncode(mergedSummaryPorts)),
        Variable.withString(jsonEncode(serviceJson)),
      ],
    );
    await saveDeviceSnapshot(scanId, device);
    final DeviceRecord record = (await getDeviceByIp(networkKey, device.ip))!;
    return SaveDeviceOutcome(isNew: isNew, isTrusted: trusted, device: record);
  });

  Future<void> saveDeviceSnapshot(String scanId, DiscoveredDevice device) async {
    await _execute(
      '''INSERT OR REPLACE INTO scan_devices
        (scan_id, ip, hostname, vendor, device_type, open_ports_json)
        VALUES (?, ?, NULLIF(?, ''), ?, ?, ?)''',
      <Variable<Object>>[
        Variable.withString(scanId),
        Variable.withString(device.ip),
        Variable.withString(device.hostname ?? ''),
        Variable.withString(device.vendor),
        Variable.withString(device.deviceType),
        Variable.withString(jsonEncode(device.openPorts)),
      ],
    );
  }

  Future<void> saveTargetSnapshot({
    required String scanId,
    required String ip,
    required List<PortResult> ports,
  }) async {
    await _execute(
      '''INSERT OR REPLACE INTO scan_devices
        (scan_id, ip, hostname, vendor, device_type, open_ports_json)
        VALUES (?, ?, NULL, 'Unknown', 'unknown', ?)''',
      <Variable<Object>>[
        Variable.withString(scanId),
        Variable.withString(ip),
        Variable.withString(jsonEncode(ports.map((PortResult result) => result.port).toList())),
      ],
    );
  }

  Future<List<DeviceRecord>> getDevices(
    String networkKey, {
    String query = '',
    String filter = 'all',
  }) async {
    final List<String> conditions = <String>['network_key = ?'];
    final List<Variable<Object>> variables = <Variable<Object>>[Variable.withString(networkKey)];
    if (filter == 'trusted') {
      conditions.add('is_trusted = 1');
    } else if (filter == 'unknown') {
      conditions.add('is_trusted = 0');
    } else if (filter == 'new') {
      conditions.add('is_new = 1');
    }
    final String trimmed = query.trim().toLowerCase();
    if (trimmed.isNotEmpty) {
      conditions.add("LOWER(COALESCE(custom_name, '') || ' ' || COALESCE(hostname, '') || ' ' || ip || ' ' || vendor) LIKE ? ESCAPE '\\'");
      final String escaped = trimmed.replaceAll('\\', '\\\\').replaceAll('%', '\\%').replaceAll('_', '\\_');
      variables.add(Variable.withString('%$escaped%'));
    }
    final List<QueryRow> rows = await _select(
      'SELECT * FROM devices WHERE ${conditions.join(' AND ')} ORDER BY last_seen DESC',
      variables,
    );
    final List<DeviceRecord> devices = rows.map((QueryRow row) => DeviceRecord.fromRow(row.data)).toList();
    devices.sort((DeviceRecord a, DeviceRecord b) => _compareIps(a.ip, b.ip));
    return devices;
  }

  Future<DeviceRecord?> getDeviceByIp(String networkKey, String ip) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM devices WHERE network_key = ? AND ip = ?',
      <Variable<Object>>[Variable.withString(networkKey), Variable.withString(ip)],
    );
    return rows.isEmpty ? null : DeviceRecord.fromRow(rows.first.data);
  }

  Future<DeviceRecord?> getDeviceById(int id) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM devices WHERE id = ?',
      <Variable<Object>>[Variable.withInt(id)],
    );
    return rows.isEmpty ? null : DeviceRecord.fromRow(rows.first.data);
  }

  Future<void> renameDevice(int id, String? name) async {
    await _execute(
      "UPDATE devices SET custom_name = NULLIF(?, '') WHERE id = ?",
      <Variable<Object>>[Variable.withString(name?.trim() ?? ''), Variable.withInt(id)],
    );
  }

  Future<void> updateDeviceVendor(int id, String vendor) async {
    await _execute(
      'UPDATE devices SET vendor = ? WHERE id = ?',
      <Variable<Object>>[Variable.withString(vendor), Variable.withInt(id)],
    );
  }

  Future<void> setDeviceTrusted(int id, bool trusted) async {
    await _execute(
      'UPDATE devices SET is_trusted = ?, is_new = 0 WHERE id = ?',
      <Variable<Object>>[Variable.withInt(trusted ? 1 : 0), Variable.withInt(id)],
    );
  }

  Future<void> markDeviceSeen(int id) async {
    await _execute('UPDATE devices SET is_new = 0 WHERE id = ?', <Variable<Object>>[Variable.withInt(id)]);
  }

  Future<void> updateDevicePorts(String networkKey, String ip, List<int> ports) async {
    await _execute(
      'UPDATE devices SET open_ports = ? WHERE network_key = ? AND ip = ?',
      <Variable<Object>>[
        Variable.withString(jsonEncode(ports)),
        Variable.withString(networkKey),
        Variable.withString(ip),
      ],
    );
  }

  Future<List<DeviceSnapshot>> getScanDevices(String scanId) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM scan_devices WHERE scan_id = ? ORDER BY ip',
      <Variable<Object>>[Variable.withString(scanId)],
    );
    return rows.map((QueryRow row) => DeviceSnapshot.fromRow(row.data)).toList();
  }

  Future<void> savePortResults(String scanId, String ip, List<PortResult> results, int scannedAt) =>
      _transaction<void>(() => _replacePortResults(scanId, ip, results, scannedAt));

  Future<void> _replacePortResults(
    String scanId,
    String ip,
    List<PortResult> results,
    int scannedAt,
  ) async {
    await _execute('DELETE FROM port_results WHERE scan_id = ?', <Variable<Object>>[Variable.withString(scanId)]);
    for (final PortResult result in results) {
      await _execute(
        '''INSERT INTO port_results
          (scan_id, ip, port, service, risk, banner, product, version, scanned_at)
          VALUES (?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?)''',
        <Variable<Object>>[
          Variable.withString(scanId),
          Variable.withString(ip),
          Variable.withInt(result.port),
          Variable.withString(result.service),
          Variable.withString(result.risk),
          Variable.withString(result.banner ?? ''),
          Variable.withString(result.product ?? ''),
          Variable.withString(result.version ?? ''),
          Variable.withInt(scannedAt),
        ],
      );
    }
  }

  Future<void> completePortScan({
    required String scanId,
    required String networkKey,
    required String ip,
    required List<PortResult> results,
    required int scannedAt,
    required Map<String, dynamic> summary,
    List<int>? scannedPorts,
  }) =>
      _transaction<void>(() async {
        await _replacePortResults(scanId, ip, results, scannedAt);
        await saveTargetSnapshot(scanId: scanId, ip: ip, ports: results);
        final DeviceRecord? known = await getDeviceByIp(networkKey, ip);
        if (known != null) {
          final Set<int> retested = scannedPorts?.toSet() ?? const <int>{};
          final List<int> merged = <int>{
            // Partial/cancelled scans cannot prove that an unretested port closed.
            ...known.openPorts.where((int port) => scannedPorts == null || !retested.contains(port)),
            ...results.map((PortResult result) => result.port),
          }.toList()
            ..sort();
          await updateDevicePorts(networkKey, ip, merged);
          await _execute(
            "UPDATE scan_devices SET hostname = NULLIF(?, ''), vendor = ?, device_type = ? WHERE scan_id = ? AND ip = ?",
            <Variable<Object>>[
              Variable.withString(known.hostname ?? ''),
              Variable.withString(known.vendor),
              Variable.withString(known.deviceType),
              Variable.withString(scanId),
              Variable.withString(ip),
            ],
          );
        }
        await finishScan(scanId, summary, deviceCount: 1);
      });

  Future<List<StoredPortResult>> getPortResults(String scanId) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM port_results WHERE scan_id = ? ORDER BY port',
      <Variable<Object>>[Variable.withString(scanId)],
    );
    return rows.map((QueryRow row) => StoredPortResult.fromRow(row.data)).toList();
  }

  Future<void> saveChecks(String scanId, String category, List<AuditCheckModel> checks) =>
      _transaction<void>(() async {
    await _execute(
      'DELETE FROM check_results WHERE scan_id = ?',
      <Variable<Object>>[Variable.withString(scanId)],
    );
    final int now = DateTime.now().millisecondsSinceEpoch;
    for (final AuditCheckModel check in checks) {
      await _execute(
        '''INSERT INTO check_results
          (scan_id, category, check_id, status, severity, details_json, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)''',
        <Variable<Object>>[
          Variable.withString(scanId),
          Variable.withString(category),
          Variable.withString(check.id),
          Variable.withString(check.status),
          Variable.withString(check.severity),
          Variable.withString(jsonEncode(check.details)),
          Variable.withInt(now),
        ],
      );
    }
  });

  Future<List<StoredCheck>> getChecks(String scanId) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM check_results WHERE scan_id = ? ORDER BY id',
      <Variable<Object>>[Variable.withString(scanId)],
    );
    return rows.map((QueryRow row) => StoredCheck.fromRow(row.data)).toList();
  }

  Future<List<StoredCheck>> getLatestChecks(String networkKey) async {
    final List<QueryRow> rows = await _select(
      '''SELECT c.* FROM check_results c
        INNER JOIN scans s ON s.id = c.scan_id
        WHERE s.network_key = ? AND c.id IN (
          SELECT MAX(c2.id) FROM check_results c2
          INNER JOIN scans s2 ON s2.id = c2.scan_id
          WHERE s2.network_key = ?
            AND s2.summary NOT LIKE '%"started":true%'
            AND s2.summary NOT LIKE '%"cancelled":true%'
            AND s2.summary NOT LIKE '%"error":%'
          GROUP BY c2.check_id
        ) ORDER BY c.check_id''',
      <Variable<Object>>[Variable.withString(networkKey), Variable.withString(networkKey)],
    );
    return rows.map((QueryRow row) => StoredCheck.fromRow(row.data)).toList();
  }

  Future<ScanComparison> compareScans(String olderId, String newerId) =>
      _serialized<ScanComparison>(() async {
    final ScanRecord? olderScan = await getScan(olderId);
    final ScanRecord? newerScan = await getScan(newerId);
    if (olderScan == null || newerScan == null) throw StateError('Comparison scan not found');
    final List<DeviceSnapshot> older = await getScanDevices(olderId);
    final List<DeviceSnapshot> newer = await getScanDevices(newerId);
    final Map<String, DeviceSnapshot> oldByIp = <String, DeviceSnapshot>{for (final DeviceSnapshot d in older) d.ip: d};
    final Map<String, DeviceSnapshot> newByIp = <String, DeviceSnapshot>{for (final DeviceSnapshot d in newer) d.ip: d};
    final List<DeviceSnapshot> added = newer.where((DeviceSnapshot d) => !oldByIp.containsKey(d.ip)).toList();
    final List<DeviceSnapshot> removed = older.where((DeviceSnapshot d) => !newByIp.containsKey(d.ip)).toList();
    final List<PortChange> changes = <PortChange>[];
    final Set<int> newerScanned = _portList(newerScan.summary['scannedPorts']);
    const Set<int> discoveryProbes = <int>{80, 443, 22, 53, 8080, 5353};
    final bool portToPort = olderScan.scanType == 'ports' && newerScan.scanType == 'ports';
    final bool discoveryToDiscovery = olderScan.scanType == 'devices' && newerScan.scanType == 'devices';
    for (final DeviceSnapshot current in newer) {
      final DeviceSnapshot? previous = oldByIp[current.ip];
      if (previous == null) continue;
      final Set<int> before = previous.openPorts.toSet();
      final Set<int> after = current.openPorts.toSet();
      final List<int> opened = (portToPort || discoveryToDiscovery)
          ? (after.difference(before).toList()..sort())
          : <int>[];
      // A missing port means "closed" only when the newer scan actually retested it.
      final List<int> closed = portToPort && newerScanned.isNotEmpty
          ? (before.where(newerScanned.contains).where((int port) => !after.contains(port)).toList()..sort())
          : discoveryToDiscovery
              ? (before.where(discoveryProbes.contains).where((int port) => !after.contains(port)).toList()..sort())
              : <int>[];
      if (opened.isNotEmpty || closed.isNotEmpty) {
        changes.add(PortChange(ip: current.ip, newPorts: opened, closedPorts: closed));
      }
    }
    return ScanComparison(newDevices: added, missingDevices: removed, portChanges: changes);
  });

  Future<ScanDetailsBundle> getScanDetails(String scanId) =>
      _serialized<ScanDetailsBundle>(() async {
        final ScanRecord? scan = await getScan(scanId);
        if (scan == null) throw StateError('Scan not found: $scanId');
        return ScanDetailsBundle(
          scan: scan,
          devices: await getScanDevices(scanId),
          ports: await getPortResults(scanId),
          checks: await getChecks(scanId),
        );
      });

  Future<void> addAlert({
    required String networkKey,
    required String? deviceIp,
    required String titleKey,
    required String body,
  }) async {
    await _execute(
      '''INSERT INTO alerts (created_at, network_key, device_ip, title_key, body, is_read)
        VALUES (?, ?, NULLIF(?, ''), ?, ?, 0)''',
      <Variable<Object>>[
        Variable.withInt(DateTime.now().millisecondsSinceEpoch),
        Variable.withString(networkKey),
        Variable.withString(deviceIp ?? ''),
        Variable.withString(titleKey),
        Variable.withString(body),
      ],
    );
  }

  Future<List<AlertRecord>> getAlerts({int limit = 100}) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?',
      <Variable<Object>>[Variable.withInt(limit.clamp(1, 500).toInt())],
    );
    return rows.map((QueryRow row) => AlertRecord.fromRow(row.data)).toList();
  }

  Future<int> unreadAlertCount() async {
    final List<QueryRow> rows = await _select('SELECT COUNT(*) AS count FROM alerts WHERE is_read = 0');
    return asInt(rows.first.data['count']);
  }

  Future<void> markAllAlertsRead() async {
    await _execute('UPDATE alerts SET is_read = 1');
  }

  Future<void> addBlockedBatch(String batchId, int timestamp, List<Map<String, dynamic>> entries) =>
      _transaction<void>(() async {
        if (batchId.isNotEmpty) {
          final List<QueryRow> existing = await _select(
            'SELECT batch_id FROM blocked_batches WHERE batch_id = ?',
            <Variable<Object>>[Variable.withString(batchId)],
          );
          if (existing.isNotEmpty) return;
          await _execute(
            'INSERT INTO blocked_batches (batch_id, created_at) VALUES (?, ?)',
            <Variable<Object>>[Variable.withString(batchId), Variable.withInt(DateTime.now().millisecondsSinceEpoch)],
          );
        }
        for (final Map<String, dynamic> entry in entries) {
          final String domain = entry['domain'] as String? ?? '';
          if (domain.isEmpty) continue;
          await _execute(
            'INSERT INTO blocked_domains (domain, blocked_at, hit_count) VALUES (?, ?, ?)',
            <Variable<Object>>[
              Variable.withString(domain),
              Variable.withInt(timestamp),
              Variable.withInt(asInt(entry['count'], 1).clamp(1, 1000000).toInt()),
            ],
          );
        }
        await _execute(
          '''DELETE FROM blocked_domains WHERE id NOT IN
            (SELECT id FROM blocked_domains ORDER BY id DESC LIMIT 2000)''',
        );
        await _execute(
          '''DELETE FROM blocked_batches WHERE batch_id NOT IN
            (SELECT batch_id FROM blocked_batches ORDER BY created_at DESC LIMIT 500)''',
        );
      });

  Future<List<BlockedDomainRecord>> getBlockedDomains({int limit = 200}) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM blocked_domains ORDER BY id DESC LIMIT ?',
      <Variable<Object>>[Variable.withInt(limit.clamp(1, 1000).toInt())],
    );
    return rows.map((QueryRow row) => BlockedDomainRecord.fromRow(row.data)).toList();
  }

  Future<void> clearBlockedDomains() async {
    await _execute('DELETE FROM blocked_domains');
  }

  Future<List<FilterRule>> getFilterRules(String type) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM filter_rules WHERE rule_type = ? ORDER BY domain',
      <Variable<Object>>[Variable.withString(type)],
    );
    return rows.map((QueryRow row) => FilterRule.fromRow(row.data)).toList();
  }

  Future<void> putFilterRule(String domain, String type) async {
    await _execute(
      'INSERT OR REPLACE INTO filter_rules (domain, rule_type, created_at) VALUES (?, ?, ?)',
      <Variable<Object>>[
        Variable.withString(domain),
        Variable.withString(type),
        Variable.withInt(DateTime.now().millisecondsSinceEpoch),
      ],
    );
  }

  Future<void> deleteFilterRule(String domain) async {
    await _execute('DELETE FROM filter_rules WHERE domain = ?', <Variable<Object>>[Variable.withString(domain)]);
  }

  Future<CachedCve?> getCachedCve(String key, {Duration maxAge = const Duration(days: 7)}) async {
    final List<QueryRow> rows = await _select(
      'SELECT * FROM cve_cache WHERE cache_key = ?',
      <Variable<Object>>[Variable.withString(key)],
    );
    if (rows.isEmpty) return null;
    final Map<String, dynamic> row = rows.first.data;
    final int fetchedAt = asInt(row['fetched_at']);
    if (DateTime.now().millisecondsSinceEpoch - fetchedAt > maxAge.inMilliseconds) return null;
    final List<dynamic> raw = jsonDecode(row['response_json'] as String? ?? '[]') as List<dynamic>;
    final List<CveItem> items = raw.whereType<Map<String, dynamic>>().map((Map<String, dynamic> item) {
      return CveItem(
        id: item['id'] as String? ?? '',
        severity: item['severity'] as String? ?? 'UNKNOWN',
        summaryEn: item['summaryEn'] as String? ?? '',
        summaryAr: item['summaryAr'] as String? ?? '',
        url: item['url'] as String? ?? '',
        cached: true,
      );
    }).toList();
    return CachedCve(items: items, fetchedAt: fetchedAt);
  }

  Future<void> cacheCve(String key, String service, String version, List<CveItem> items) async {
    await _execute(
      '''INSERT OR REPLACE INTO cve_cache
        (cache_key, service, version, response_json, fetched_at) VALUES (?, ?, ?, ?, ?)''',
      <Variable<Object>>[
        Variable.withString(key),
        Variable.withString(service),
        Variable.withString(version),
        Variable.withString(jsonEncode(items.map((CveItem item) => item.toJson()).toList())),
        Variable.withInt(DateTime.now().millisecondsSinceEpoch),
      ],
    );
  }

  Future<void> replaceBlocklistSource(String source, Set<String> domains, {required bool enabled}) =>
      _transaction<void>(() async {
    await _execute(
      'DELETE FROM blocklist_entries WHERE source = ?',
      <Variable<Object>>[Variable.withString(source)],
    );
    final List<String> list = domains.toList();
    const int chunkSize = 150;
    final int now = DateTime.now().millisecondsSinceEpoch;
    for (int start = 0; start < list.length; start += chunkSize) {
      final List<String> chunk = list.sublist(start, (start + chunkSize).clamp(0, list.length).toInt());
      final String placeholders = List<String>.filled(chunk.length, '(?, ?, ?)').join(',');
      final List<Variable<Object>> variables = <Variable<Object>>[];
      for (final String domain in chunk) {
        variables
          ..add(Variable.withString(domain))
          ..add(Variable.withString(source))
          ..add(Variable.withInt(now));
      }
      await _execute(
        'INSERT OR REPLACE INTO blocklist_entries (domain, source, updated_at) VALUES $placeholders',
        variables,
      );
    }
    await setBlocklistMeta(
      url: source,
      enabled: enabled,
      updatedAt: now,
      domainCount: list.length,
    );
  });

  Future<void> setBlocklistMeta({
    required String url,
    required bool enabled,
    required int updatedAt,
    required int domainCount,
    String? error,
  }) async {
    await _execute(
      '''INSERT OR REPLACE INTO blocklist_meta
        (url, enabled, updated_at, domain_count, last_error) VALUES (?, ?, ?, ?, NULLIF(?, ''))''',
      <Variable<Object>>[
        Variable.withString(url),
        Variable.withInt(enabled ? 1 : 0),
        Variable.withInt(updatedAt),
        Variable.withInt(domainCount),
        Variable.withString(error ?? ''),
      ],
    );
  }

  Future<void> removeBlocklistSource(String url) => _transaction<void>(() async {
        await _execute('DELETE FROM blocklist_entries WHERE source = ?', <Variable<Object>>[Variable.withString(url)]);
        await _execute('DELETE FROM blocklist_meta WHERE url = ?', <Variable<Object>>[Variable.withString(url)]);
      });

  Future<List<BlocklistMeta>> getBlocklistMeta() async {
    final List<QueryRow> rows = await _select('SELECT * FROM blocklist_meta ORDER BY url');
    return rows.map((QueryRow row) => BlocklistMeta.fromRow(row.data)).toList();
  }

  Future<Set<String>> getEnabledRemoteDomains() async {
    final List<QueryRow> rows = await _select(
      '''SELECT DISTINCT e.domain FROM blocklist_entries e
        INNER JOIN blocklist_meta m ON m.url = e.source WHERE m.enabled = 1''',
    );
    return rows.map((QueryRow row) => row.data['domain'] as String).toSet();
  }

  Future<void> clearAll() => _transaction<void>(() async {
    const List<String> tables = <String>[
      'scan_devices',
      'port_results',
      'check_results',
      'scans',
      'devices',
      'alerts',
      'blocked_domains',
      'blocked_batches',
      'filter_rules',
      'cve_cache',
      'blocklist_entries',
      'blocklist_meta',
    ];
    for (final String table in tables) {
      await _execute('DELETE FROM $table');
    }
    await _execute(
      "DELETE FROM sqlite_sequence WHERE name IN ('devices', 'port_results', 'check_results', 'alerts', 'blocked_domains')",
    );
  });

  static Set<int> _portList(dynamic raw) {
    if (raw is! List) return const <int>{};
    return raw.map(asInt).where((int port) => port > 0).toSet();
  }

  static int _compareIps(String a, String b) {
    final List<int> left = a.split('.').map((String part) => int.tryParse(part) ?? 0).toList();
    final List<int> right = b.split('.').map((String part) => int.tryParse(part) ?? 0).toList();
    for (int i = 0; i < 4 && i < left.length && i < right.length; i++) {
      final int comparison = left[i].compareTo(right[i]);
      if (comparison != 0) return comparison;
    }
    return a.compareTo(b);
  }
}
