import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../core/db/app_database.dart';
import '../core/settings/settings_controller.dart';
import '../core/utils/domain_utils.dart';

class BlocklistException implements Exception {
  const BlocklistException(this.messageKey);
  final String messageKey;
}

class BlocklistService {
  Set<String>? _starter;

  Future<Set<String>> starterDomains() async {
    if (_starter != null) return _starter!;
    final String raw = await rootBundle.loadString('assets/data/dns_blocklist.txt');
    _starter = parse(raw);
    return _starter!;
  }

  Set<String> parse(String content) {
    final Set<String> domains = <String>{};
    for (String line in const LineSplitter().convert(content)) {
      line = line.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith('!') || line.startsWith('@@')) continue;
      String candidate = '';
      if (line.startsWith('||')) {
        candidate = line.substring(2).split(RegExp(r'[\^/$]')).first;
      } else {
        final String withoutComment = line.split('#').first.trim();
        final List<String> fields = withoutComment.split(RegExp(r'\s+'));
        if (fields.length >= 2 && _isAddressToken(fields.first)) {
          candidate = fields[1];
        } else if (fields.length == 1) {
          candidate = fields.first;
        }
      }
      if (<String>{'localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost'}.contains(candidate)) {
        continue;
      }
      final String? domain = normalizeDomain(candidate);
      if (domain != null && domain != '0.0.0.0') domains.add(domain);
      if (domains.length > 100000) {
        throw const BlocklistException('error.list_too_large');
      }
    }
    return domains;
  }

  Future<int> updateSource(
    BlocklistSourceSetting source,
    AppDatabase database,
  ) async {
    final Uri? uri = Uri.tryParse(source.url.trim());
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        source.url.length > 2048) {
      throw const BlocklistException('error.invalid_list_url');
    }
    final http.Client client = http.Client();
    try {
      final http.Request request = http.Request('GET', uri)
        ..followRedirects = false
        ..headers['Accept'] = 'text/plain, text/*;q=0.9, */*;q=0.1'
        ..headers['User-Agent'] = 'NetGuard-Blocklist-Updater/1.0';
      // One outer budget covers DNS/connect/TLS, headers, idle gaps and the complete body.
      final Set<String> domains = await _download(client, request).timeout(const Duration(seconds: 20));
      if (domains.isEmpty) throw const BlocklistException('error.list_empty');
      await database.replaceBlocklistSource(source.url, domains, enabled: source.enabled);
      return domains.length;
    } on TimeoutException {
      throw const BlocklistException('error.list_download_failed');
    } on http.ClientException {
      throw const BlocklistException('error.list_download_failed');
    } on BlocklistException {
      rethrow;
    } catch (_) {
      throw const BlocklistException('error.list_download_failed');
    } finally {
      client.close();
    }
  }

  Future<Set<String>> _download(http.Client client, http.Request request) async {
    final http.StreamedResponse response = await client.send(request);
    if (response.statusCode != 200 || (response.contentLength ?? 0) > 5 * 1024 * 1024) {
      throw const BlocklistException('error.list_download_failed');
    }
    final BytesBuilder bytes = BytesBuilder(copy: false);
    await for (final List<int> chunk in response.stream.timeout(const Duration(seconds: 20))) {
      if (bytes.length + chunk.length > 5 * 1024 * 1024) {
        throw const BlocklistException('error.list_too_large');
      }
      bytes.add(chunk);
    }
    return parse(utf8.decode(bytes.takeBytes(), allowMalformed: true));
  }

  static bool _isAddressToken(String value) =>
      value == '0.0.0.0' || value == '127.0.0.1' || value == '::1' || value == '::' || value == 'fe80::1%lo0';
}
