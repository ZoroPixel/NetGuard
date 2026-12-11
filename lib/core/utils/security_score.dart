import '../l10n/finding_copy.dart';
import '../models/database_models.dart';

class ScoreIssue {
  const ScoreIssue({required this.id, required this.weight, required this.status});
  final String id;
  final int weight;
  final String status;

  FindingText text(bool arabic) => FindingCatalog.forCheck(id, arabic);
}

class SecurityScoreResult {
  const SecurityScoreResult({
    required this.score,
    required this.completedGroups,
    required this.issues,
  });

  final int score;
  final int completedGroups;
  final List<ScoreIssue> issues;
  int get totalGroups => 4;
  String get band => score >= 80 ? 'green' : score >= 50 ? 'orange' : 'red';
  String get labelKey => score >= 80 ? 'scoreExcellent' : score >= 50 ? 'scoreFair' : 'scorePoor';
}

abstract final class SecurityScoreCalculator {
  static const Set<int> _riskyPorts = <int>{
    21, 23, 69, 135, 139, 445, 512, 513, 873, 1433, 1521, 1723, 2049, 2375,
    3306, 3389, 5432, 5900, 5984, 6379, 8086, 9200, 11211, 27017,
  };

  static SecurityScoreResult calculate({
    required List<StoredCheck> checks,
    required List<DeviceRecord> devices,
    required List<ScanRecord> scans,
  }) {
    int deduction = 0;
    final List<ScoreIssue> issues = <ScoreIssue>[];
    final Map<String, int> categoryDeduction = <String, int>{};

    for (final StoredCheck check in checks) {
      int weight = _weightFor(check);
      if (weight <= 0) continue;
      final int used = categoryDeduction[check.category] ?? 0;
      final int allowed = (35 - used).clamp(0, 35).toInt();
      weight = weight.clamp(0, allowed).toInt();
      categoryDeduction[check.category] = used + weight;
      deduction += weight;
      if (weight > 0) issues.add(ScoreIssue(id: check.checkId, weight: weight, status: check.status));
    }

    final int newUntrusted = devices.where((DeviceRecord device) => device.isNew && !device.isTrusted).length;
    if (newUntrusted > 0) {
      final int weight = (newUntrusted * 3).clamp(0, 9).toInt();
      deduction += weight;
      issues.add(ScoreIssue(id: 'devices.new_untrusted', weight: weight, status: 'warn'));
    }

    int portWeight = 0;
    for (final DeviceRecord device in devices) {
      final int riskyCount = device.openPorts.where(_riskyPorts.contains).length;
      if (riskyCount > 0) portWeight += riskyCount >= 2 ? 5 : 3;
    }
    final int cappedPortWeight = portWeight.clamp(0, 15).toInt();
    deduction += cappedPortWeight;
    if (cappedPortWeight > 0) {
      issues.add(ScoreIssue(id: 'ports.risky_exposed', weight: cappedPortWeight, status: 'warn'));
    }

    int completed = 0;
    if (scans.any((ScanRecord scan) => scan.scanType == 'devices' && _completedScan(scan))) completed++;
    if (checks.any((StoredCheck check) => check.checkId == 'router.admin_http')) completed++;
    if (checks.any((StoredCheck check) => check.checkId == 'wifi.encryption')) completed++;
    if (checks.any((StoredCheck check) => check.checkId == 'dns.hijack')) completed++;

    issues.sort((ScoreIssue a, ScoreIssue b) => b.weight.compareTo(a.weight));
    return SecurityScoreResult(
      score: (100 - deduction).clamp(0, 100).toInt(),
      completedGroups: completed,
      issues: issues.take(5).toList(),
    );
  }

  static bool _completedScan(ScanRecord scan) =>
      scan.summary['started'] != true && scan.summary['cancelled'] != true && !scan.summary.containsKey('error');

  static int _weightFor(StoredCheck check) {
    if (check.status == 'pass') return 0;
    // Inconclusive checks communicate uncertainty; they never masquerade as confirmed attacks.
    if (check.details['inconclusive'] == true || check.details['reason'] == 'check_unavailable') return 0;
    if (check.checkId == 'dns.leak' && check.details['checked'] == false) return 0;
    if (check.checkId == 'dns.hijack' && check.status == 'warn') return 0;
    if (check.checkId == 'router.default_credentials' && check.status == 'warn') return 0;
    if (check.checkId == 'wifi.evil_twin' && check.details['reason'] == 'ssid_unavailable') return 0;
    if (check.checkId == 'wifi.encryption' && check.details['encryption'] == 'Unknown') return 0;
    if (check.checkId == 'dns.captive_portal' && check.details['unavailable'] == true) return 0;
    if (check.checkId == 'dns.mitm' && check.status == 'warn') {
      final List<dynamic> domains = check.details['domains'] as List<dynamic>? ?? const <dynamic>[];
      final bool onlyUnavailable = domains.isNotEmpty && domains.every(
            (dynamic item) => item is Map && item['errorKind'] != null && item['errorKind'] != 'certificate_validation',
          );
      if (onlyUnavailable) return 0;
    }
    const Map<String, int> special = <String, int>{
      'wifi.encryption': 40,
      'router.default_credentials': 35,
      'dns.mitm': 30,
      'dns.hijack': 24,
      'router.admin_http': 20,
      'router.telnet': 16,
      'router.ftp': 14,
      'wifi.evil_twin': 14,
      'wifi.wps': 10,
      'router.upnp': 7,
      'router.ssh': 5,
      'dns.captive_portal': 5,
      'dns.packet_loss': 3,
    };
    final int base = special[check.checkId] ??
        switch (check.severity) {
          'critical' => 30,
          'high' => 18,
          'medium' => 8,
          'low' => 3,
          _ => 0,
        };
    if (base <= 0) return 0;
    if (check.status == 'warn') {
      return (base * 0.55).round().clamp(1, base).toInt();
    }
    return base;
  }
}
