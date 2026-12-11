import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'app.dart';
import 'core/db/app_database.dart';
import 'core/settings/settings_controller.dart';
import 'services/notification_service.dart';
import 'services/platform_service.dart';
import 'services/providers.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final SharedPreferences preferences = await SharedPreferences.getInstance();
  final AppDatabase database = await AppDatabase.open();
  final NotificationService notifications = NotificationService();
  await notifications.initialize();

  final ProviderContainer container = ProviderContainer(
    overrides: <Override>[
      sharedPreferencesProvider.overrideWithValue(preferences),
      appDatabaseProvider.overrideWithValue(database),
      notificationServiceProvider.overrideWithValue(notifications),
    ],
  );
  final AppSettings settings = container.read(settingsProvider);
  await container.read(platformServiceProvider).configureSafety(
        consentAccepted: settings.consentAccepted,
        concurrency: settings.scanConcurrency,
        timeoutMs: settings.scanTimeoutMs,
        languageCode: settings.localeCode,
      );

  runApp(UncontrolledProviderScope(container: container, child: const NetGuardApp()));
}
