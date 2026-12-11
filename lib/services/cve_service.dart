import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../core/db/app_database.dart';
import '../core/models/database_models.dart';
import '../core/models/network_models.dart';

class CveLookupException implements Exception {
  const CveLookupException();
}

class CveService {
  CveService(this._database);
  final AppDatabase _database;
  List<CveItem>? _offlineEntries;
  static final RegExp _addressPattern = RegExp(r'(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}');
  static final RegExp _productPattern = RegExp(r'^[a-zA-Z0-9 ._-]{1,60}$');
  static final RegExp _versionPattern = RegExp(r'^[a-zA-Z0-9._+~-]{1,40}$');

  Future<List<CveItem>> lookup({
    required String? product,
    required String? version,
    required bool allowOnline,
  }) async {
    final String cleanProduct = product?.trim() ?? '';
    final String cleanVersion = version?.trim() ?? '';
    if (cleanProduct.isEmpty || cleanVersion.isEmpty) return const <CveItem>[];
    if (!_productPattern.hasMatch(cleanProduct) ||
        !_versionPattern.hasMatch(cleanVersion) ||
        _addressPattern.hasMatch(cleanProduct) ||
        _addressPattern.hasMatch(cleanVersion)) {
      // Never send a banner, IP, MAC, or free-form identifier to an online API.
      return const <CveItem>[];
    }
    final String key = '${cleanProduct.toLowerCase()}|$cleanVersion';
    final CachedCve? cached = await _database.getCachedCve(key);
    if (cached != null) {
      // A negative NVD cache entry must still use the bundled exact-match fallback.
      if (cached.items.isNotEmpty) return cached.items;
      return _offline(cleanProduct, cleanVersion);
    }

    if (allowOnline) {
      try {
        final List<CveItem> online = await _queryNvd(cleanProduct, cleanVersion);
        await _database.cacheCve(key, cleanProduct, cleanVersion, online);
        if (online.isNotEmpty) return online;
      } catch (_) {
        final List<CveItem> fallback = await _offline(cleanProduct, cleanVersion);
        if (fallback.isNotEmpty) return fallback.map((CveItem item) => item.copyWith(cached: true)).toList();
        throw const CveLookupException();
      }
    }
    return _offline(cleanProduct, cleanVersion);
  }

  Future<List<CveItem>> _queryNvd(String product, String version) async {
    final Uri uri = Uri.https(
      'services.nvd.nist.gov',
      '/rest/json/cves/2.0',
      <String, String>{
        'keywordSearch': '$product $version',
        'resultsPerPage': '10',
      },
    );
    final http.Response response = await http
        .get(uri, headers: const <String, String>{'Accept': 'application/json'})
        .timeout(const Duration(seconds: 15));
    if (response.statusCode != 200 || response.bodyBytes.length > 3 * 1024 * 1024) {
      throw const CveLookupException();
    }
    final Map<String, dynamic> root = jsonDecode(utf8.decode(response.bodyBytes)) as Map<String, dynamic>;
    final List<dynamic> vulnerabilities = root['vulnerabilities'] as List<dynamic>? ?? const <dynamic>[];
    final List<CveItem> results = <CveItem>[];
    for (final dynamic wrapper in vulnerabilities) {
      if (wrapper is! Map<String, dynamic>) continue;
      final Map<String, dynamic>? cve = wrapper['cve'] as Map<String, dynamic>?;
      if (cve == null) continue;
      final String id = cve['id'] as String? ?? '';
      if (!id.startsWith('CVE-')) continue;
      final List<dynamic> descriptions = cve['descriptions'] as List<dynamic>? ?? const <dynamic>[];
      String summary = '';
      for (final dynamic item in descriptions) {
        if (item is Map<String, dynamic> && item['lang'] == 'en') {
          summary = item['value'] as String? ?? '';
          break;
        }
      }
      final Map<String, dynamic> metrics = cve['metrics'] as Map<String, dynamic>? ?? <String, dynamic>{};
      String severity = 'UNKNOWN';
      for (final String metricName in <String>['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
        final List<dynamic>? metricList = metrics[metricName] as List<dynamic>?;
        if (metricList == null || metricList.isEmpty || metricList.first is! Map<String, dynamic>) continue;
        final Map<String, dynamic> metric = metricList.first as Map<String, dynamic>;
        final Map<String, dynamic>? data = metric['cvssData'] as Map<String, dynamic>?;
        severity = (data?['baseSeverity'] ?? metric['baseSeverity'] ?? 'UNKNOWN').toString().toUpperCase();
        break;
      }
      results.add(
        CveItem(
          id: id,
          severity: severity,
          summaryEn: summary,
          summaryAr: '',
          url: 'https://nvd.nist.gov/vuln/detail/$id',
        ),
      );
    }
    return results;
  }

  Future<List<CveItem>> _offline(String product, String version) async {
    if (_offlineEntries == null) {
      final String raw = await rootBundle.loadString('assets/data/offline_cves.json');
      final Map<String, dynamic> root = jsonDecode(raw) as Map<String, dynamic>;
      _rawEntries = (root['entries'] as List<dynamic>).whereType<Map<String, dynamic>>().toList();
      _offlineEntries = _rawEntries!.map((Map<String, dynamic> item) {
        return CveItem(
          id: item['id'] as String? ?? '',
          severity: item['severity'] as String? ?? 'UNKNOWN',
          summaryEn: item['summaryEn'] as String? ?? '',
          summaryAr: item['summaryAr'] as String? ?? '',
          url: item['url'] as String? ?? '',
          cached: true,
        );
      }).toList();
    }
    final String normalized = product.toLowerCase();
    return _offlineEntries!
        .where((CveItem item) => item.id.isNotEmpty)
        .where((CveItem item) {
          final Map<String, dynamic>? raw = _rawEntry(item.id);
          return raw != null &&
              (raw['product'] as String).toLowerCase() == normalized &&
              raw['version'] == version;
        })
        .toList();
  }

  List<Map<String, dynamic>>? _rawEntries;
  Map<String, dynamic>? _rawEntry(String id) {
    // The small fallback remains in memory in its original form for exact product/version matching.
    if (_rawEntries == null) return null;
    for (final Map<String, dynamic> entry in _rawEntries!) {
      if (entry['id'] == id) return entry;
    }
    return null;
  }
}
