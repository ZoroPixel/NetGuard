import 'dart:convert';

import 'package:flutter/services.dart';

class OuiService {
  Map<String, String>? _vendors;

  Future<void> warmUp() async {
    if (_vendors != null) return;
    final String raw = await rootBundle.loadString('assets/data/oui_table.json');
    final Map<String, dynamic> decoded = jsonDecode(raw) as Map<String, dynamic>;
    _vendors = (decoded['vendors'] as Map<String, dynamic>).map(
      (String key, dynamic value) => MapEntry(key.toUpperCase(), value.toString()),
    );
  }

  Future<String> vendorFor(String? mac) async {
    if (mac == null || mac.length < 8) return 'Unknown';
    final String normalized = mac.toUpperCase().replaceAll('-', ':');
    if (normalized.length >= 2 && <String>['2', '6', 'A', 'E'].contains(normalized[1])) {
      return 'Unknown';
    }
    await warmUp();
    return _vendors?[normalized.substring(0, 8)] ?? 'Unknown';
  }
}
