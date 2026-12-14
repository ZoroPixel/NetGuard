import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/network_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import 'wifi_audit_controller.dart';

class WifiAuditPage extends ConsumerStatefulWidget {
  const WifiAuditPage({super.key});

  @override
  ConsumerState<WifiAuditPage> createState() => _WifiAuditPageState();
}

class _WifiAuditPageState extends ConsumerState<WifiAuditPage> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(wifiAuditControllerProvider.notifier).loadLatest();
    });
  }

  @override
  Widget build(BuildContext context) {
    final WifiAuditState state = ref.watch(wifiAuditControllerProvider);
    final WifiAuditController controller = ref.read(wifiAuditControllerProvider.notifier);
    final WifiAuditResult? result = state.result;
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('wifiAuditTitle'))),
      body: state.loading
          ? const ListSkeleton()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: <Widget>[
                if (result != null) _GradeCard(result: result),
                const SizedBox(height: 12),
                if (state.running)
                  FilledButton.tonalIcon(
                    onPressed: controller.cancel,
                    icon: const Icon(Icons.stop_rounded),
                    label: Text(context.tr('cancelScan')),
                  )
                else
                  FilledButton.icon(
                    onPressed: () => controller.start(context),
                    icon: const Icon(Icons.wifi_find_rounded),
                    label: Text(context.tr('runWifiAudit')),
                  ),
                if (state.running) ...<Widget>[
                  const SizedBox(height: 16),
                  LinearProgressIndicator(value: state.completed / state.total, minHeight: 7),
                ],
                if (result != null && !result.freshScanRequested) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(
                    context.tr('freshScanThrottled'),
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
                  ),
                ],
                if (state.errorCode != null || state.errorMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(
                      context.errorText(state.errorCode),
                      style: TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
                  ),
                SectionTitle(context.tr('seeDetails')),
                if (state.checks.isEmpty && !state.running)
                  EmptyState(
                    icon: Icons.wifi_lock_rounded,
                    title: context.tr('wifiAuditTitle'),
                    body: context.tr('runChecksHint'),
                  )
                else
                  ...state.checks.map((AuditCheckModel check) => AuditCheckCard(check: check)),
                if (result != null) ...<Widget>[
                  SectionTitle(context.tr('channelCongestion')),
                  _ChannelChart(channels: result.channels),
                  SectionTitle(context.tr('weakNetworks')),
                  ..._weakAps(result, context),
                  SectionTitle(context.tr('nearbyNetworks')),
                  if (result.nearby.isEmpty)
                    Text(context.tr('noNearby'))
                  else
                    ...result.nearby.map((WifiAccessPoint ap) => _AccessPointTile(ap: ap)),
                ],
              ],
            ),
    );
  }

  List<Widget> _weakAps(WifiAuditResult result, BuildContext context) {
    final List<WifiAccessPoint> weak = result.nearby
        .where((WifiAccessPoint ap) => <String>{'Open', 'WEP', 'WPA'}.contains(ap.security))
        .toList();
    if (weak.isEmpty) return <Widget>[Text(context.tr('noResults'))];
    return weak.map((WifiAccessPoint ap) => _AccessPointTile(ap: ap)).toList();
  }
}

class _GradeCard extends StatelessWidget {
  const _GradeCard({required this.result});
  final WifiAuditResult result;

  @override
  Widget build(BuildContext context) {
    final bool strong = <String>{'A', 'B'}.contains(result.grade);
    final Color color = strong ? const Color(0xFF16855B) : result.grade == 'C' ? const Color(0xFFD07A12) : Theme.of(context).colorScheme.error;
    return Card(
      elevation: 0,
      color: color.withValues(alpha: 0.12),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          children: <Widget>[
            Container(
              width: 68,
              height: 68,
              alignment: Alignment.center,
              decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(20)),
              child: Text(result.grade, style: const TextStyle(color: Colors.white, fontWeight: FontWeight.w900, fontSize: 34)),
            ),
            const SizedBox(width: 18),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(context.tr('encryptionGrade', <String, Object?>{'grade': result.grade}), style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
                  const SizedBox(height: 6),
                  Text('${result.encryption}${result.currentChannel > 0 ? ' • ${context.tr('channel', <String, Object?>{'number': result.currentChannel})}' : ''}'),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ChannelChart extends StatelessWidget {
  const _ChannelChart({required this.channels});
  final List<ChannelUsage> channels;

  @override
  Widget build(BuildContext context) {
    if (channels.isEmpty) return Text(context.tr('noResults'));
    final int maximum = channels.map((ChannelUsage item) => item.count).fold(1, math.max);
    final ColorScheme colors = Theme.of(context).colorScheme;
    return Card(
      elevation: 0,
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        padding: const EdgeInsets.fromLTRB(14, 20, 14, 12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: channels.map((ChannelUsage item) {
            final double height = 18 + (item.count / maximum) * 92;
            return Padding(
              padding: const EdgeInsets.symmetric(horizontal: 5),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.end,
                children: <Widget>[
                  Text(item.count.toString(), style: Theme.of(context).textTheme.labelSmall),
                  const SizedBox(height: 4),
                  Tooltip(
                    message: '${item.band} • ${context.tr('networksCount', <String, Object?>{'count': item.count})}',
                    child: Container(
                      width: 26,
                      height: height,
                      decoration: BoxDecoration(
                        color: item.band == '2.4 GHz' ? colors.primary : colors.tertiary,
                        borderRadius: const BorderRadius.vertical(top: Radius.circular(6)),
                      ),
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(item.channel.toString(), style: Theme.of(context).textTheme.labelSmall),
                ],
              ),
            );
          }).toList(),
        ),
      ),
    );
  }
}

class _AccessPointTile extends StatelessWidget {
  const _AccessPointTile({required this.ap});
  final WifiAccessPoint ap;

  @override
  Widget build(BuildContext context) {
    final bool weak = <String>{'Open', 'WEP', 'WPA'}.contains(ap.security);
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 7),
      child: ListTile(
        leading: Icon(weak ? Icons.wifi_off_outlined : Icons.wifi_rounded, color: weak ? const Color(0xFFD07A12) : null),
        title: Row(
          children: <Widget>[
            Expanded(child: Text(ap.ssid?.isNotEmpty == true ? ap.ssid! : context.tr('hiddenNetwork'))),
            if (ap.connected) StatusPill(status: 'pass', label: context.tr('connectedAp')),
          ],
        ),
        subtitle: Text(
          '${ap.bssid ?? ''}\n${ap.security}${ap.wps ? ' • WPS' : ''} • ${context.tr('channel', <String, Object?>{'number': ap.channel})} • ${ap.band} • ${signalLabel(context, ap.rssi)} (${ap.rssi} dBm)',
          textDirection: TextDirection.ltr,
          textAlign: TextAlign.start,
        ),
        isThreeLine: true,
      ),
    );
  }
}
