import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:permission_handler/permission_handler.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/l10n/finding_copy.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/utils/security_score.dart';
import '../../core/widgets/common.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';
import '../devices/device_scan_controller.dart';
import '../dns/dns_integrity_page.dart';
import '../ports/port_scan_page.dart';
import '../protection/protection_controller.dart';
import '../router/router_check_page.dart';
import '../wifi/wifi_audit_page.dart';

class DashboardPage extends ConsumerWidget {
  const DashboardPage({super.key, required this.onSelectTab});
  final ValueChanged<int> onSelectTab;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final AsyncValue<NetworkDetails?> networkState = ref.watch(currentNetworkProvider);
    final AsyncValue<DashboardData> dataState = ref.watch(dashboardDataProvider);
    final ProtectionState protection = ref.watch(protectionControllerProvider);
    final int unreadAlerts = ref.watch(alertsProvider).asData?.value.where((AlertRecord item) => !item.isRead).length ?? 0;
    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(context.tr('appName'), style: const TextStyle(fontWeight: FontWeight.w900)),
            Text(context.tr('dashboardTitle'), style: Theme.of(context).textTheme.labelSmall),
          ],
        ),
        actions: <Widget>[
          IconButton(
            tooltip: context.tr('alerts'),
            onPressed: () => _showAlerts(context, ref),
            icon: Badge(
              isLabelVisible: unreadAlerts > 0,
              label: Text(unreadAlerts > 99 ? '99+' : unreadAlerts.toString()),
              child: const Icon(Icons.notifications_none_rounded),
            ),
          ),
          IconButton(
            tooltip: context.tr('refresh'),
            onPressed: () => ref.read(currentNetworkProvider.notifier).refresh(),
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () async {
          await ref.read(currentNetworkProvider.notifier).refresh();
          ref.invalidate(dashboardDataProvider);
          ref.invalidate(alertsProvider);
        },
        child: networkState.when(
          loading: () => const ListSkeleton(),
          error: (Object error, StackTrace stack) {
            final AppPlatformError details = describePlatformError(error);
            return LayoutBuilder(
              builder: (BuildContext context, BoxConstraints constraints) => SingleChildScrollView(
                physics: const AlwaysScrollableScrollPhysics(),
                child: SizedBox(
                  height: constraints.maxHeight,
                  child: FriendlyError(
                    code: details.code,
                    message: details.message,
                    onRetry: () => ref.read(currentNetworkProvider.notifier).refresh(),
                    onOpenLocation: details.code == 'LOCATION_OFF'
                        ? () => ref.read(platformServiceProvider).openLocationSettings()
                        : null,
                    onOpenSettings: details.code?.contains('PERMISSION') == true ? openAppSettings : null,
                  ),
                ),
              ),
            );
          },
          data: (NetworkDetails? network) {
            if (network == null) return const SizedBox.shrink();
            final DashboardData? data = dataState.asData?.value;
            final SecurityScoreResult score = SecurityScoreCalculator.calculate(
              checks: data?.checks ?? const <StoredCheck>[],
              devices: data?.devices ?? const <DeviceRecord>[],
              scans: data?.scans ?? const <ScanRecord>[],
            );
            return ListView(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 28),
              children: <Widget>[
                _NetworkCard(network: network),
                if (network.metadataLimited)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Card(
                      elevation: 0,
                      color: Theme.of(context).colorScheme.tertiaryContainer.withValues(alpha: 0.5),
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Text(context.tr('metadataLimited'), style: const TextStyle(height: 1.45)),
                      ),
                    ),
                  ),
                const SizedBox(height: 14),
                if (dataState.isLoading && data == null)
                  const SizedBox(height: 160, child: Center(child: CircularProgressIndicator()))
                else
                  _ScoreCard(score: score),
                const SizedBox(height: 16),
                GridView.count(
                  crossAxisCount: 2,
                  shrinkWrap: true,
                  physics: const NeverScrollableScrollPhysics(),
                  childAspectRatio: 1.5,
                  mainAxisSpacing: 10,
                  crossAxisSpacing: 10,
                  children: <Widget>[
                    _QuickAction(
                      icon: Icons.radar_rounded,
                      label: context.tr('scanNetwork'),
                      onTap: () async {
                        await ref.read(deviceScanControllerProvider.notifier).start(context);
                        onSelectTab(1);
                      },
                    ),
                    _QuickAction(
                      icon: Icons.router_outlined,
                      label: context.tr('checkRouter'),
                      onTap: () => _push(context, const RouterCheckPage()),
                    ),
                    _QuickAction(
                      icon: Icons.wifi_lock_rounded,
                      label: context.tr('wifiSecurity'),
                      onTap: () => _push(context, const WifiAuditPage()),
                    ),
                    _QuickAction(
                      icon: Icons.shield_outlined,
                      label: context.tr('dnsProtection'),
                      onTap: () => onSelectTab(3),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: () => _push(context, const PortScannerPage()),
                        icon: const Icon(Icons.lan_outlined),
                        label: Text(context.tr('portScanner')),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: () => _push(context, const DnsIntegrityPage()),
                        icon: const Icon(Icons.network_check_rounded),
                        label: Text(context.tr('dnsIntegrity')),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Card(
                  elevation: 0,
                  child: SwitchListTile(
                    value: protection.running,
                    onChanged: protection.busy
                        ? null
                        : (bool value) => ref.read(protectionControllerProvider.notifier).toggle(context, value),
                    secondary: Icon(protection.running ? Icons.shield_rounded : Icons.shield_outlined),
                    title: Text(context.tr('dnsProtection'), style: const TextStyle(fontWeight: FontWeight.w700)),
                    subtitle: Text(
                      '${context.tr(protection.running ? 'protectionActive' : 'protectionInactive')} • ${protection.blockedTotal} ${context.tr('blockedRequests')}',
                    ),
                  ),
                ),
                if (data != null && data.scans.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(
                      '${context.tr('lastScan')}: ${formatDateTime(context, data.scans.first.scannedAt)}',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
              ],
            );
          },
        ),
      ),
    );
  }

  static void _push(BuildContext context, Widget page) {
    Navigator.of(context).push<void>(MaterialPageRoute<void>(builder: (_) => page));
  }

  static Future<void> _showAlerts(BuildContext context, WidgetRef ref) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (BuildContext sheetContext) => SafeArea(
        child: SizedBox(
          height: MediaQuery.sizeOf(sheetContext).height * 0.62,
          child: Consumer(
            builder: (BuildContext context, WidgetRef ref, Widget? child) {
              final AsyncValue<List<AlertRecord>> alerts = ref.watch(alertsProvider);
              return Column(
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 20),
                    child: Row(
                      children: <Widget>[
                        Expanded(child: Text(context.tr('alerts'), style: Theme.of(context).textTheme.titleLarge)),
                        TextButton(
                          onPressed: () async {
                            await ref.read(appDatabaseProvider).markAllAlertsRead();
                            ref.read(localDataRevisionProvider.notifier).state++;
                          },
                          child: Text(context.tr('markRead')),
                        ),
                      ],
                    ),
                  ),
                  Expanded(
                    child: alerts.when(
                      loading: () => const Center(child: CircularProgressIndicator()),
                      error: (_, __) => Center(child: Text(context.tr('errorGeneric'))),
                      data: (List<AlertRecord> items) => items.isEmpty
                          ? Center(child: Text(context.tr('noAlerts')))
                          : ListView.builder(
                              itemCount: items.length,
                              itemBuilder: (BuildContext context, int index) {
                                final AlertRecord alert = items[index];
                                return ListTile(
                                  leading: Icon(
                                    alert.isRead ? Icons.notifications_none : Icons.notification_important_rounded,
                                    color: alert.isRead ? null : Theme.of(context).colorScheme.primary,
                                  ),
                                  title: Text(context.tr('newDeviceJoined')),
                                  subtitle: Text('${alert.body}\n${formatDateTime(context, alert.createdAt)}'),
                                  isThreeLine: true,
                                );
                              },
                            ),
                    ),
                  ),
                ],
              );
            },
          ),
        ),
      ),
    );
    ref.read(localDataRevisionProvider.notifier).state++;
  }
}

class _NetworkCard extends StatelessWidget {
  const _NetworkCard({required this.network});
  final NetworkDetails network;

  @override
  Widget build(BuildContext context) {
    return Card(
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                CircleAvatar(
                  backgroundColor: Theme.of(context).colorScheme.primaryContainer,
                  child: const Icon(Icons.wifi_rounded),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(context.tr('currentNetwork'), style: Theme.of(context).textTheme.labelMedium),
                      Text(
                        network.ssid ?? context.tr('hiddenSsid'),
                        style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
                      ),
                    ],
                  ),
                ),
                StatusPill(status: 'pass', label: network.band),
              ],
            ),
            const Divider(height: 26),
            Wrap(
              spacing: 12,
              runSpacing: 14,
              children: <Widget>[
                _Detail(label: context.tr('phoneIp'), value: network.phoneIp),
                _Detail(label: context.tr('gateway'), value: network.gatewayIp),
                _Detail(label: context.tr('bssid'), value: network.bssid ?? context.tr('unknown')),
                _Detail(
                  label: context.tr('signal'),
                  value: '${signalLabel(context, network.rssi)} (${network.rssi} dBm)',
                ),
                _Detail(label: context.tr('linkSpeed'), value: '${network.linkSpeedMbps} Mbps'),
                _Detail(label: context.tr('encryption'), value: network.encryption),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _Detail extends StatelessWidget {
  const _Detail({required this.label, required this.value});
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 150,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(label, style: Theme.of(context).textTheme.labelSmall?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant)),
          const SizedBox(height: 3),
          Text(value, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700)),
        ],
      ),
    );
  }
}

class _ScoreCard extends StatelessWidget {
  const _ScoreCard({required this.score});
  final SecurityScoreResult score;

  @override
  Widget build(BuildContext context) {
    final Color color = switch (score.band) {
      'green' => const Color(0xFF16855B),
      'orange' => const Color(0xFFD07A12),
      _ => Theme.of(context).colorScheme.error,
    };
    return Card(
      elevation: 0,
      color: color.withValues(alpha: 0.09),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Row(
              children: <Widget>[
                SizedBox(
                  width: 104,
                  height: 104,
                  child: Stack(
                    alignment: Alignment.center,
                    children: <Widget>[
                      SizedBox(
                        width: 96,
                        height: 96,
                        child: CircularProgressIndicator(
                          value: score.score / 100,
                          strokeWidth: 10,
                          strokeCap: StrokeCap.round,
                          color: color,
                          backgroundColor: color.withValues(alpha: 0.15),
                        ),
                      ),
                      Text(score.score.toString(), style: TextStyle(fontSize: 30, fontWeight: FontWeight.w900, color: color)),
                    ],
                  ),
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(context.tr('securityScore'), style: Theme.of(context).textTheme.labelLarge),
                      const SizedBox(height: 4),
                      Text(context.tr(score.labelKey), style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800, color: color)),
                      const SizedBox(height: 7),
                      Text(
                        context.tr('partialScore', <String, Object?>{'done': score.completedGroups, 'total': score.totalGroups}),
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(height: 1.4),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            if (score.completedGroups < score.totalGroups) ...<Widget>[
              const SizedBox(height: 10),
              Text(context.tr('runChecksHint'), style: Theme.of(context).textTheme.bodySmall),
            ],
            SectionTitle(context.tr('topIssues')),
            if (score.issues.isEmpty)
              Text(context.tr('noIssues'))
            else
              ...score.issues.map((ScoreIssue issue) {
                final FindingText copy = issue.text(context.l10n.isArabic);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Icon(statusIcon(issue.status), size: 20, color: statusColor(context, issue.status)),
                      const SizedBox(width: 8),
                      Expanded(child: Text(copy.title, style: const TextStyle(fontWeight: FontWeight.w600))),
                      Text('−${issue.weight}', style: TextStyle(color: statusColor(context, issue.status), fontWeight: FontWeight.w800)),
                    ],
                  ),
                );
              }),
          ],
        ),
      ),
    );
  }
}

class _QuickAction extends StatelessWidget {
  const _QuickAction({required this.icon, required this.label, required this.onTap});
  final IconData icon;
  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.55),
      borderRadius: BorderRadius.circular(18),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              Icon(icon, color: Theme.of(context).colorScheme.primary, size: 28),
              const SizedBox(height: 8),
              Text(label, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w800)),
            ],
          ),
        ),
      ),
    );
  }
}
