import 'package:flutter/material.dart';

import '../../core/l10n/app_localizations.dart';

enum PermissionTopic { location, nearbyWifi, notifications, vpn }

class PermissionRationalePage extends StatelessWidget {
  const PermissionRationalePage({super.key, required this.topic});

  final PermissionTopic topic;

  static Future<bool> show(BuildContext context, PermissionTopic topic) async {
    final bool? accepted = await Navigator.of(context).push<bool>(
      MaterialPageRoute<bool>(builder: (_) => PermissionRationalePage(topic: topic)),
    );
    return accepted ?? false;
  }

  @override
  Widget build(BuildContext context) {
    final (IconData icon, String body) = switch (topic) {
      PermissionTopic.location => (Icons.location_on_outlined, context.tr('permissionWhyLocation')),
      PermissionTopic.nearbyWifi => (Icons.wifi_find_rounded, context.tr('permissionWhyNearby')),
      PermissionTopic.notifications => (Icons.notifications_active_outlined, context.tr('permissionWhyNotifications')),
      PermissionTopic.vpn => (Icons.vpn_lock_outlined, context.tr('permissionWhyVpn')),
    };
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('appName'))),
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const Spacer(),
              Container(
                width: 92,
                height: 92,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: Theme.of(context).colorScheme.primaryContainer,
                  borderRadius: BorderRadius.circular(28),
                ),
                child: Icon(icon, size: 46, color: Theme.of(context).colorScheme.onPrimaryContainer),
              ),
              const SizedBox(height: 26),
              Text(
                context.tr('permissionTitle'),
                style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800),
              ),
              const SizedBox(height: 16),
              Text(body, style: Theme.of(context).textTheme.bodyLarge?.copyWith(height: 1.65)),
              const SizedBox(height: 14),
              Chip(
                avatar: const Icon(Icons.shield_outlined, size: 18),
                label: Text(context.tr('localOnly')),
              ),
              const Spacer(),
              FilledButton(
                onPressed: () => Navigator.of(context).pop(true),
                child: Text(context.tr('permissionContinue')),
              ),
              const SizedBox(height: 10),
              TextButton(
                onPressed: () => Navigator.of(context).pop(false),
                child: Text(context.tr('permissionNotNow')),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
