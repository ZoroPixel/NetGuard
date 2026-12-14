dynamic normalizeChannelValue(dynamic value) {
  if (value is Map) {
    return value.map<String, dynamic>(
      (key, dynamic item) => MapEntry(key.toString(), normalizeChannelValue(item)),
    );
  }
  if (value is List) {
    return value.map<dynamic>(normalizeChannelValue).toList();
  }
  return value;
}

Map<String, dynamic> channelMap(dynamic value) {
  if (value is! Map) return <String, dynamic>{};
  return normalizeChannelValue(value) as Map<String, dynamic>;
}

int asInt(dynamic value, [int fallback = 0]) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.tryParse(value?.toString() ?? '') ?? fallback;
}

double? asNullableDouble(dynamic value) {
  if (value is num) return value.toDouble();
  return double.tryParse(value?.toString() ?? '');
}

class NetworkDetails {
  const NetworkDetails({
    required this.gatewayIp,
    required this.phoneIp,
    required this.prefixLength,
    required this.scanPrefixLength,
    required this.netmaskIp,
    required this.rssi,
    required this.linkSpeedMbps,
    required this.frequencyMhz,
    required this.band,
    required this.encryption,
    required this.networkKey,
    required this.metadataLimited,
    this.ssid,
    this.bssid,
  });

  final String gatewayIp;
  final String phoneIp;
  final int prefixLength;
  final int scanPrefixLength;
  final String netmaskIp;
  final int rssi;
  final int linkSpeedMbps;
  final int frequencyMhz;
  final String band;
  final String encryption;
  final String networkKey;
  final bool metadataLimited;
  final String? ssid;
  final String? bssid;

  factory NetworkDetails.fromMap(Map<dynamic, dynamic> map) => NetworkDetails(
        ssid: map['ssid'] as String?,
        bssid: map['bssid'] as String?,
        gatewayIp: map['gatewayIp'] as String? ?? '',
        phoneIp: map['phoneIp'] as String? ?? '',
        prefixLength: asInt(map['prefixLength'], 24),
        scanPrefixLength: asInt(map['scanPrefixLength'], 24),
        netmaskIp: map['netmaskIp'] as String? ?? '',
        rssi: asInt(map['rssi'], -127),
        linkSpeedMbps: asInt(map['linkSpeedMbps']),
        frequencyMhz: asInt(map['frequencyMhz']),
        band: map['band'] as String? ?? 'Unknown',
        encryption: map['encryption'] as String? ?? 'Unknown',
        networkKey: map['networkKey'] as String? ?? '',
        metadataLimited: map['metadataLimited'] == true,
      );

  String get displaySsid => ssid?.isNotEmpty == true ? ssid! : 'Wi-Fi';

  NetworkDetails copyWith({String? networkKey}) => NetworkDetails(
        ssid: ssid,
        bssid: bssid,
        gatewayIp: gatewayIp,
        phoneIp: phoneIp,
        prefixLength: prefixLength,
        scanPrefixLength: scanPrefixLength,
        netmaskIp: netmaskIp,
        rssi: rssi,
        linkSpeedMbps: linkSpeedMbps,
        frequencyMhz: frequencyMhz,
        band: band,
        encryption: encryption,
        networkKey: networkKey ?? this.networkKey,
        metadataLimited: metadataLimited,
      );
}

class DeviceService {
  const DeviceService({
    required this.source,
    this.hostname,
    this.service,
    this.port,
    this.server,
  });

  final String source;
  final String? hostname;
  final String? service;
  final int? port;
  final String? server;

  factory DeviceService.fromMap(Map<dynamic, dynamic> map) => DeviceService(
        source: map['source'] as String? ?? '',
        hostname: map['hostname'] as String?,
        service: map['service'] as String?,
        port: map['port'] == null ? null : asInt(map['port']),
        server: map['server'] as String?,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'source': source,
        'hostname': hostname,
        'service': service,
        'port': port,
        'server': server,
      };
}

class DiscoveredDevice {
  const DiscoveredDevice({
    required this.ip,
    required this.vendor,
    required this.openPorts,
    required this.services,
    required this.deviceType,
    required this.isGateway,
    required this.isThisDevice,
    this.hostname,
    this.mac,
    this.macSource,
  });

  final String ip;
  final String vendor;
  final List<int> openPorts;
  final List<DeviceService> services;
  final String deviceType;
  final bool isGateway;
  final bool isThisDevice;
  final String? hostname;
  final String? mac;
  final String? macSource;

  factory DiscoveredDevice.fromMap(Map<dynamic, dynamic> map) => DiscoveredDevice(
        ip: map['ip'] as String? ?? '',
        hostname: map['hostname'] as String?,
        mac: map['mac'] as String?,
        macSource: map['macSource'] as String?,
        vendor: map['vendor'] as String? ?? 'Unknown',
        openPorts: (map['openPorts'] as List<dynamic>? ?? const <dynamic>[])
            .map((dynamic value) => asInt(value))
            .where((int value) => value > 0)
            .toList(),
        services: (map['services'] as List<dynamic>? ?? const <dynamic>[])
            .whereType<Map<dynamic, dynamic>>()
            .map(DeviceService.fromMap)
            .toList(),
        deviceType: map['deviceType'] as String? ?? 'unknown',
        isGateway: map['isGateway'] == true,
        isThisDevice: map['isThisDevice'] == true,
      );

  DiscoveredDevice copyWith({String? vendor, String? hostname}) => DiscoveredDevice(
        ip: ip,
        hostname: hostname ?? this.hostname,
        mac: mac,
        macSource: macSource,
        vendor: vendor ?? this.vendor,
        openPorts: openPorts,
        services: services,
        deviceType: deviceType,
        isGateway: isGateway,
        isThisDevice: isThisDevice,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'ip': ip,
        'hostname': hostname,
        'mac': mac,
        'macSource': macSource,
        'vendor': vendor,
        'openPorts': openPorts,
        'services': services.map((DeviceService service) => service.toJson()).toList(),
        'deviceType': deviceType,
        'isGateway': isGateway,
        'isThisDevice': isThisDevice,
      };
}

class PortResult {
  const PortResult({
    required this.port,
    required this.service,
    required this.risk,
    this.banner,
    this.product,
    this.version,
  });

  final int port;
  final String service;
  final String risk;
  final String? banner;
  final String? product;
  final String? version;

  factory PortResult.fromMap(Map<dynamic, dynamic> map) => PortResult(
        port: asInt(map['port']),
        service: map['service'] as String? ?? 'TCP',
        risk: map['risk'] as String? ?? 'info',
        banner: map['banner'] as String?,
        product: map['product'] as String?,
        version: map['version'] as String?,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'port': port,
        'service': service,
        'risk': risk,
        'banner': banner,
        'product': product,
        'version': version,
      };
}

class AuditCheckModel {
  const AuditCheckModel({
    required this.id,
    required this.status,
    required this.severity,
    required this.details,
  });

  final String id;
  final String status;
  final String severity;
  final Map<String, dynamic> details;

  factory AuditCheckModel.fromMap(Map<dynamic, dynamic> map) => AuditCheckModel(
        id: map['id'] as String? ?? 'unknown',
        status: map['status'] as String? ?? 'warn',
        severity: map['severity'] as String? ?? 'low',
        details: channelMap(map['details']),
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'status': status,
        'severity': severity,
        'details': details,
      };
}

class WifiAccessPoint {
  const WifiAccessPoint({
    required this.rssi,
    required this.frequencyMhz,
    required this.channel,
    required this.band,
    required this.security,
    required this.wps,
    required this.connected,
    this.ssid,
    this.bssid,
  });

  final int rssi;
  final int frequencyMhz;
  final int channel;
  final String band;
  final String security;
  final bool wps;
  final bool connected;
  final String? ssid;
  final String? bssid;

  factory WifiAccessPoint.fromMap(Map<dynamic, dynamic> map) => WifiAccessPoint(
        ssid: map['ssid'] as String?,
        bssid: map['bssid'] as String?,
        rssi: asInt(map['rssi'], -127),
        frequencyMhz: asInt(map['frequencyMhz']),
        channel: asInt(map['channel']),
        band: map['band'] as String? ?? '',
        security: map['security'] as String? ?? 'Unknown',
        wps: map['wps'] == true,
        connected: map['connected'] == true,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'ssid': ssid,
        'bssid': bssid,
        'rssi': rssi,
        'frequencyMhz': frequencyMhz,
        'channel': channel,
        'band': band,
        'security': security,
        'wps': wps,
        'connected': connected,
      };
}

class ChannelUsage {
  const ChannelUsage({required this.channel, required this.count, required this.band});

  final int channel;
  final int count;
  final String band;

  factory ChannelUsage.fromMap(Map<dynamic, dynamic> map) => ChannelUsage(
        channel: asInt(map['channel']),
        count: asInt(map['count']),
        band: map['band'] as String? ?? '',
      );

  Map<String, dynamic> toJson() => <String, dynamic>{'channel': channel, 'count': count, 'band': band};
}

class WifiAuditResult {
  const WifiAuditResult({
    required this.encryption,
    required this.grade,
    required this.freshScanRequested,
    required this.currentChannel,
    required this.nearby,
    required this.channels,
    this.wpsDetected,
  });

  final String encryption;
  final String grade;
  final bool freshScanRequested;
  final int currentChannel;
  final List<WifiAccessPoint> nearby;
  final List<ChannelUsage> channels;
  final bool? wpsDetected;

  factory WifiAuditResult.fromMap(Map<dynamic, dynamic> map) => WifiAuditResult(
        encryption: map['encryption'] as String? ?? 'Unknown',
        grade: map['grade'] as String? ?? '?',
        wpsDetected: map['wpsDetected'] as bool?,
        freshScanRequested: map['freshScanRequested'] == true,
        currentChannel: asInt(map['currentChannel']),
        nearby: (map['nearby'] as List<dynamic>? ?? const <dynamic>[])
            .whereType<Map<dynamic, dynamic>>()
            .map(WifiAccessPoint.fromMap)
            .toList(),
        channels: (map['channels'] as List<dynamic>? ?? const <dynamic>[])
            .whereType<Map<dynamic, dynamic>>()
            .map(ChannelUsage.fromMap)
            .toList(),
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'encryption': encryption,
        'grade': grade,
        'wpsDetected': wpsDetected,
        'freshScanRequested': freshScanRequested,
        'currentChannel': currentChannel,
        'nearby': nearby.map((WifiAccessPoint ap) => ap.toJson()).toList(),
        'channels': channels.map((ChannelUsage channel) => channel.toJson()).toList(),
      };
}

class CveItem {
  const CveItem({
    required this.id,
    required this.severity,
    required this.summaryEn,
    required this.summaryAr,
    required this.url,
    this.cached = false,
  });

  final String id;
  final String severity;
  final String summaryEn;
  final String summaryAr;
  final String url;
  final bool cached;

  CveItem copyWith({bool? cached}) => CveItem(
        id: id,
        severity: severity,
        summaryEn: summaryEn,
        summaryAr: summaryAr,
        url: url,
        cached: cached ?? this.cached,
      );

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'severity': severity,
        'summaryEn': summaryEn,
        'summaryAr': summaryAr,
        'url': url,
      };
}
