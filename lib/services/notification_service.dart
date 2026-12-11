import 'package:flutter_local_notifications/flutter_local_notifications.dart';

class NotificationService {
  static const String _channelId = 'netguard_device_alerts';
  final FlutterLocalNotificationsPlugin _plugin = FlutterLocalNotificationsPlugin();
  bool _initialized = false;

  Future<void> initialize() async {
    if (_initialized) return;
    const AndroidInitializationSettings android =
        AndroidInitializationSettings('@drawable/ic_stat_shield');
    await _plugin.initialize(const InitializationSettings(android: android));
    final AndroidFlutterLocalNotificationsPlugin? androidPlugin =
        _plugin.resolvePlatformSpecificImplementation<AndroidFlutterLocalNotificationsPlugin>();
    await androidPlugin?.createNotificationChannel(
      const AndroidNotificationChannel(
        _channelId,
        'NetGuard device alerts',
        description: 'Alerts for newly discovered untrusted devices on your own Wi-Fi',
        importance: Importance.defaultImportance,
      ),
    );
    _initialized = true;
  }

  Future<void> showNewDevices({
    required int count,
    required String title,
    required String body,
  }) async {
    await initialize();
    await _plugin.show(
      4100,
      title,
      body,
      const NotificationDetails(
        android: AndroidNotificationDetails(
          _channelId,
          'NetGuard device alerts',
          channelDescription: 'Local new-device alerts',
          importance: Importance.defaultImportance,
          priority: Priority.defaultPriority,
          icon: '@drawable/ic_stat_shield',
        ),
      ),
    );
  }

  Future<void> cancelAll() => _plugin.cancelAll();
}
