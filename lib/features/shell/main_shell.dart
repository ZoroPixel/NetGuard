import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../services/providers.dart';
import '../dashboard/dashboard_page.dart';
import '../devices/device_scan_controller.dart';
import '../devices/devices_page.dart';
import '../history/history_page.dart';
import '../protection/protection_page.dart';
import '../settings/settings_page.dart';

class MainShell extends ConsumerStatefulWidget {
  const MainShell({super.key});

  @override
  ConsumerState<MainShell> createState() => _MainShellState();
}

class _MainShellState extends ConsumerState<MainShell> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    final int unread = ref.watch(alertsProvider).asData?.value.where((AlertRecord alert) => !alert.isRead).length ?? 0;
    final List<Widget> pages = <Widget>[
      DashboardPage(onSelectTab: _selectTab),
      const DevicesPage(),
      const HistoryPage(),
      const ProtectionPage(),
      const SettingsPage(),
    ];
    return Scaffold(
      body: IndexedStack(index: _index, children: pages),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: _selectTab,
        destinations: <NavigationDestination>[
          NavigationDestination(icon: const Icon(Icons.home_outlined), selectedIcon: const Icon(Icons.home_rounded), label: context.tr('nav.dashboard')),
          NavigationDestination(
            icon: Badge(
              isLabelVisible: unread > 0,
              label: Text(unread > 99 ? '99+' : unread.toString()),
              child: const Icon(Icons.devices_other_outlined),
            ),
            selectedIcon: const Icon(Icons.devices_other_rounded),
            label: context.tr('nav.devices'),
          ),
          NavigationDestination(icon: const Icon(Icons.history_rounded), selectedIcon: const Icon(Icons.history_toggle_off_rounded), label: context.tr('nav.history')),
          NavigationDestination(icon: const Icon(Icons.shield_outlined), selectedIcon: const Icon(Icons.shield_rounded), label: context.tr('nav.protection')),
          NavigationDestination(icon: const Icon(Icons.settings_outlined), selectedIcon: const Icon(Icons.settings_rounded), label: context.tr('nav.settings')),
        ],
      ),
    );
  }

  void _selectTab(int index) {
    setState(() => _index = index);
    if (index == 1) ref.read(deviceScanControllerProvider.notifier).loadDevices();
  }
}
