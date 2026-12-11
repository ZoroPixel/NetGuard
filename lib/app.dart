import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'core/l10n/app_localizations.dart';
import 'core/settings/settings_controller.dart';
import 'core/theme/app_theme.dart';
import 'features/onboarding/onboarding_page.dart';
import 'features/protection/protection_controller.dart';
import 'features/shell/main_shell.dart';
import 'services/providers.dart';

class NetGuardApp extends ConsumerStatefulWidget {
  const NetGuardApp({super.key});

  @override
  ConsumerState<NetGuardApp> createState() => _NetGuardAppState();
}

class _NetGuardAppState extends ConsumerState<NetGuardApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && ref.read(settingsProvider).consentAccepted) {
      unawaited(ref.read(currentNetworkProvider.notifier).refresh());
      unawaited(ref.read(protectionControllerProvider.notifier).refreshStatus());
    }
  }

  @override
  Widget build(BuildContext context) {
    final AppSettings settings = ref.watch(settingsProvider);
    ref.listen<AppSettings>(settingsProvider, (AppSettings? previous, AppSettings next) {
      if (previous == null ||
          previous.consentAccepted != next.consentAccepted ||
          previous.scanConcurrency != next.scanConcurrency ||
          previous.scanTimeoutMs != next.scanTimeoutMs ||
          previous.localeCode != next.localeCode) {
        unawaited(
          ref.read(platformServiceProvider).configureSafety(
                consentAccepted: next.consentAccepted,
                concurrency: next.scanConcurrency,
                timeoutMs: next.scanTimeoutMs,
                languageCode: next.localeCode,
              ),
        );
      }
    });
    final bool unlocked = settings.onboardingCompleted && settings.consentAccepted;
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      onGenerateTitle: (BuildContext context) => context.tr('appName'),
      locale: settings.locale,
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        AppLocalizations.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      theme: AppTheme.light,
      darkTheme: AppTheme.dark,
      themeMode: settings.themeMode,
      home: unlocked ? const MainShell() : const OnboardingPage(),
    );
  }
}
