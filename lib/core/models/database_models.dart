import 'dart:convert';

import 'network_models.dart';

class ScanRecord {
  const ScanRecord({
    required this.id,
    required this.scannedAt,
    required this.networkName,
    required this.networkKey,
    required this.scanType,
    required this.summary,
    required this.deviceCount,
    this.target,
  });

  factory ScanRecord.fromRow(Map<String, dynamic> row) => ScanRecord(
        id: row['id'] as String,
        scannedAt: asInt(row['scanned_at']),
        networkName: row['network_name'] as String? ?? 'Wi-Fi',
        networkKey: row['network_key'] as String? ?? '',
        scanType: row['scan_type'] as String? ?? 'devices',
        target: (row['target'] as String?)?.isNotEmpty == true ? row['target'] as String : null,
        summary: _decodeMap(row['summary']),
        deviceCount: asInt(row['device_count']),
      );

  final String id;
  final int scannedAt;
  final String networkName;
  final String networkKey;
  final String scanType;
  final String? target;
  final Map<String, dynamic> summary;
  final int deviceCount;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'scannedAt': scannedAt,
        'timestampIso': DateTime.fromMillisecondsSinceEpoch(scannedAt).toIso8601String(),
        'networkName': networkName,
        'networkKey': networkKey,
        'scanType': scanType,
        'target': target,
        'summary': summary,
        'deviceCount': deviceCount,
      };
}

class DeviceRecord {
  const DeviceRecord({
    required this.id,
    required this.networkKey,
    required this.ip,
    required this.vendor,
    required this.deviceType,
    required this.isTrusted,
    required this.isNew,
    required this.firstSeen,
    required this.lastSeen,
    required this.openPorts,
    required this.services,
    this.mac,
    this.hostname,
    this.customName,
  });

  factory DeviceRecord.fromRow(Map<String, dynamic> row) => DeviceRecord(
        id: asInt(row['id']),
        networkKey: row['network_key'] as String? ?? '',
        ip: row['ip'] as String? ?? '',
        mac: row['mac'] as String?,
        hostname: row['hostname'] as String?,
        customName: row['custom_name'] as String?,
        vendor: row['vendor'] as String? ?? 'Unknown',
        deviceType: row['device_type'] as String? ?? 'unknown',
        isTrusted: asInt(row['is_trusted']) == 1,
        isNew: asInt(row['is_new']) == 1,
        firstSeen: asInt(row['first_seen']),
        lastSeen: asInt(row['last_seen']),
        openPorts: (jsonDecode(row['open_ports'] as String? ?? '[]') as List<dynamic>)
            .map((dynamic item) => asInt(item))
            .toList(),
        services: (jsonDecode(row['services'] as String? ?? '[]') as List<dynamic>)
            .whereType<Map<String, dynamic>>()
            .map(DeviceService.fromMap)
            .toList(),
      );

  final int id;
  final String networkKey;
  final String ip;
  final String? mac;
  final String? hostname;
  final String? customName;
  final String vendor;
  final String deviceType;
  final bool isTrusted;
  final bool isNew;
  final int firstSeen;
  final int lastSeen;
  final List<int> openPorts;
  final List<DeviceService> services;

  String get displayName => customName?.isNotEmpty == true
      ? customName!
      : hostname?.isNotEmpty == true
          ? hostname!
          : ip;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'ip': ip,
        'mac': mac,
        'hostname': hostname,
        'customName': customName,
        'vendor': vendor,
        'deviceType': deviceType,
        'isTrusted': isTrusted,
        'firstSeen': DateTime.fromMillisecondsSinceEpoch(firstSeen).toIso8601String(),
        'lastSeen': DateTime.fromMillisecondsSinceEpoch(lastSeen).toIso8601String(),
        'openPorts': openPorts,
        'services': services.map((DeviceService service) => service.toJson()).toList(),
      };
}

class DeviceSnapshot {
  const DeviceSnapshot({
    required this.ip,
    required this.vendor,
    required this.deviceType,
    required this.openPorts,
    this.hostname,
  });

  factory DeviceSnapshot.fromRow(Map<String, dynamic> row) => DeviceSnapshot(
        ip: row['ip'] as String? ?? '',
        hostname: row['hostname'] as String?,
        vendor: row['vendor'] as String? ?? 'Unknown',
        deviceType: row['device_type'] as String? ?? 'unknown',
        openPorts: (jsonDecode(row['open_ports_json'] as String? ?? '[]') as List<dynamic>)
            .map((dynamic item) => asInt(item))
            .toList(),
      );

  final String ip;
  final String? hostname;
  final String vendor;
  final String deviceType;
  final List<int> openPorts;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'ip': ip,
        'hostname': hostname,
        'vendor': vendor,
        'deviceType': deviceType,
        'openPorts': openPorts,
      };
}

class StoredPortResult {
  const StoredPortResult({
    required this.ip,
    required this.port,
    required this.service,
    required this.risk,
    required this.scannedAt,
    this.banner,
    this.product,
    this.version,
  });

  factory StoredPortResult.fromRow(Map<String, dynamic> row) => StoredPortResult(
        ip: row['ip'] as String? ?? '',
        port: asInt(row['port']),
        service: row['service'] as String? ?? 'TCP',
        risk: row['risk'] as String? ?? 'info',
        banner: row['banner'] as String?,
        product: row['product'] as String?,
        version: row['version'] as String?,
        scannedAt: asInt(row['scanned_at']),
      );

  final String ip;
  final int port;
  final String service;
  final String risk;
  final String? banner;
  final String? product;
  final String? version;
  final int scannedAt;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'ip': ip,
        'port': port,
        'service': service,
        'risk': risk,
        'banner': banner,
        'product': product,
        'version': version,
      };
}

class StoredCheck {
  const StoredCheck({
    required this.checkId,
    required this.category,
    required this.status,
    required this.severity,
    required this.details,
  });

  factory StoredCheck.fromRow(Map<String, dynamic> row) => StoredCheck(
        checkId: row['check_id'] as String? ?? '',
        category: row['category'] as String? ?? '',
        status: row['status'] as String? ?? 'warn',
        severity: row['severity'] as String? ?? 'low',
        details: _decodeMap(row['details_json']),
      );

  final String checkId;
  final String category;
  final String status;
  final String severity;
  final Map<String, dynamic> details;

  AuditCheckModel toAuditCheck() => AuditCheckModel(
        id: checkId,
        status: status,
        severity: severity,
        details: details,
      );

  Map<String, dynamic> toJson() => toAuditCheck().toJson();
}

class AlertRecord {
  const AlertRecord({
    required this.id,
    required this.createdAt,
    required this.networkKey,
    required this.titleKey,
    required this.body,
    required this.isRead,
    this.deviceIp,
  });

  factory AlertRecord.fromRow(Map<String, dynamic> row) => AlertRecord(
        id: asInt(row['id']),
        createdAt: asInt(row['created_at']),
        networkKey: row['network_key'] as String? ?? '',
        deviceIp: row['device_ip'] as String?,
        titleKey: row['title_key'] as String? ?? 'alert.new_device',
        body: row['body'] as String? ?? '',
        isRead: asInt(row['is_read']) == 1,
      );

  final int id;
  final int createdAt;
  final String networkKey;
  final String? deviceIp;
  final String titleKey;
  final String body;
  final bool isRead;
}

class BlockedDomainRecord {
  const BlockedDomainRecord({
    required this.id,
    required this.domain,
    required this.blockedAt,
    required this.hitCount,
  });

  factory BlockedDomainRecord.fromRow(Map<String, dynamic> row) => BlockedDomainRecord(
        id: asInt(row['id']),
        domain: row['domain'] as String? ?? '',
        blockedAt: asInt(row['blocked_at']),
        hitCount: asInt(row['hit_count'], 1),
      );

  final int id;
  final String domain;
  final int blockedAt;
  final int hitCount;
}

class FilterRule {
  const FilterRule({required this.domain, required this.ruleType, required this.createdAt});

  factory FilterRule.fromRow(Map<String, dynamic> row) => FilterRule(
        domain: row['domain'] as String? ?? '',
        ruleType: row['rule_type'] as String? ?? 'block',
        createdAt: asInt(row['created_at']),
      );

  final String domain;
  final String ruleType;
  final int createdAt;
}

class CachedCve {
  const CachedCve({required this.items, required this.fetchedAt});
  final List<CveItem> items;
  final int fetchedAt;
}

class BlocklistMeta {
  const BlocklistMeta({
    required this.url,
    required this.enabled,
    required this.updatedAt,
    required this.domainCount,
    this.lastError,
  });

  factory BlocklistMeta.fromRow(Map<String, dynamic> row) => BlocklistMeta(
        url: row['url'] as String? ?? '',
        enabled: asInt(row['enabled']) == 1,
        updatedAt: asInt(row['updated_at']),
        domainCount: asInt(row['domain_count']),
        lastError: row['last_error'] as String?,
      );

  final String url;
  final bool enabled;
  final int updatedAt;
  final int domainCount;
  final String? lastError;
}

class PortChange {
  const PortChange({required this.ip, required this.newPorts, required this.closedPorts});
  final String ip;
  final List<int> newPorts;
  final List<int> closedPorts;
}

class ScanComparison {
  const ScanComparison({
    required this.newDevices,
    required this.missingDevices,
    required this.portChanges,
  });

  final List<DeviceSnapshot> newDevices;
  final List<DeviceSnapshot> missingDevices;
  final List<PortChange> portChanges;
}

class ScanDetailsBundle {
  const ScanDetailsBundle({
    required this.scan,
    required this.devices,
    required this.ports,
    required this.checks,
  });

  final ScanRecord scan;
  final List<DeviceSnapshot> devices;
  final List<StoredPortResult> ports;
  final List<StoredCheck> checks;
}

Map<String, dynamic> _decodeMap(dynamic raw) {
  if (raw is Map<String, dynamic>) return raw;
  if (raw is String && raw.isNotEmpty) {
    try {
      final dynamic decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) return decoded;
    } on FormatException {
      return <String, dynamic>{};
    }
  }
  return <String, dynamic>{};
}
