String? normalizeDomain(String input) {
  String value = input.trim().toLowerCase();
  if (value.endsWith('.')) value = value.substring(0, value.length - 1);
  if (value.endsWith('.')) return null;
  if (value.startsWith('*.')) value = value.substring(2);
  if (value.isEmpty || value.length > 253 || value.contains('://') || value.contains('/') || value.contains(':')) {
    return null;
  }
  final RegExp label = RegExp(r'^(?!-)[a-z0-9-]{1,63}(?<!-)$');
  final List<String> parts = value.split('.');
  if (parts.length < 2 || parts.any((String part) => !label.hasMatch(part))) return null;
  if (RegExp(r'^(?:\d{1,3}\.){3}\d{1,3}$').hasMatch(value)) return null;
  return value;
}

bool looksLikePrivateIpv4(String input) {
  final List<String> parts = input.trim().split('.');
  if (parts.length != 4) return false;
  final List<int>? octets = parts.map(int.tryParse).whereType<int>().toList();
  if (octets.length != 4 || octets.any((int value) => value < 0 || value > 255)) return false;
  if (parts.any((String part) => !RegExp(r'^\d{1,3}$').hasMatch(part) || int.tryParse(part) == null)) return false;
  return octets[0] == 10 ||
      (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] == 192 && octets[1] == 168);
}

bool isValidDohUrl(String input) {
  final Uri? uri = Uri.tryParse(input.trim());
  return uri != null &&
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty &&
      !uri.hasFragment &&
      input.trim().length >= 12 &&
      input.trim().length <= 512;
}
