import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/network_models.dart';
import '../../core/widgets/common.dart';
import '../protection/protection_controller.dart';
import 'dns_integrity_controller.dart';

class DnsIntegrityPage extends ConsumerStatefulWidget {
  const DnsIntegrityPage({super.key});

  @override
  ConsumerState<DnsIntegrityPage> createState() => _DnsIntegrityPageState();
}

class _DnsIntegrityPageState extends ConsumerState<DnsIntegrityPage> {
  static const List<String> _order = <String>[
    'dns.hijack',
    'dns.leak',
    'dns.mitm',
    'dns.captive_portal',
    'dns.latency',
    'dns.packet_loss',
    'dns.download_speed',
  ];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(dnsAuditControllerProvider.notifier).loadLatest();
    });
  }

  @override
  Widget build(BuildContext context) {
    final DnsAuditState state = ref.watch(dnsAuditControllerProvider);
    final DnsAuditController controller = ref.read(dnsAuditControllerProvider.notifier);
    final bool protectedNow = ref.watch(protectionControllerProvider).running;
    final List<AuditCheckModel> checks = List<AuditCheckModel>.of(state.checks)
      ..sort((AuditCheckModel a, AuditCheckModel b) {
        final int left = _order.indexOf(a.id);
        final int right = _order.indexOf(b.id);
        return (left < 0 ? 99 : left).compareTo(right < 0 ? 99 : right);
      });
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('dnsIntegrityTitle'))),
      body: state.loading
          ? const ListSkeleton()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: <Widget>[
                Card(
                  elevation: 0,
                  color: Theme.of(context).colorScheme.secondaryContainer.withValues(alpha: 0.4),
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        const Icon(Icons.privacy_tip_outlined),
                        const SizedBox(width: 10),
                        Expanded(child: Text(context.tr('publicRequestsNote'), style: const TextStyle(height: 1.5))),
                      ],
                    ),
                  ),
                ),
                if (!protectedNow) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(context.tr('dnsLeakInactive'), style: Theme.of(context).textTheme.bodySmall),
                ],
                const SizedBox(height: 14),
                if (state.running)
                  FilledButton.tonalIcon(
                    onPressed: controller.cancel,
                    icon: const Icon(Icons.stop_rounded),
                    label: Text(context.tr('cancelScan')),
                  )
                else
                  FilledButton.icon(
                    onPressed: () => controller.start(context),
                    icon: const Icon(Icons.network_check_rounded),
                    label: Text(context.tr('runDnsAudit')),
                  ),
                if (state.running) ...<Widget>[
                  const SizedBox(height: 18),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(8),
                    child: LinearProgressIndicator(
                      value: state.total > 0 ? state.completed / state.total : null,
                      minHeight: 7,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(context.tr('progressOf', <String, Object?>{'done': state.completed, 'total': state.total})),
                ],
                if (state.errorCode != null || state.errorMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(
                      context.errorText(state.errorCode),
                      style: TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
                  ),
                if (checks.isNotEmpty) _HealthSummary(checks: checks),
                SectionTitle(context.tr('seeDetails')),
                if (checks.isEmpty && !state.running)
                  EmptyState(
                    icon: Icons.dns_outlined,
                    title: context.tr('dnsIntegrityTitle'),
                    body: context.tr('runChecksHint'),
                  )
                else
                  ...checks.map((AuditCheckModel check) => AuditCheckCard(check: check)),
              ],
            ),
    );
  }
}

class _HealthSummary extends StatelessWidget {
  const _HealthSummary({required this.checks});
  final List<AuditCheckModel> checks;

  @override
  Widget build(BuildContext context) {
    final Map<String, dynamic> latency = _details('dns.latency');
    final Map<String, dynamic> loss = _details('dns.packet_loss');
    final Map<String, dynamic> speed = _details('dns.download_speed');
    return Padding(
      padding: const EdgeInsets.only(top: 18),
      child: Row(
        children: <Widget>[
          _metric(Icons.speed_rounded, context.tr('averageLatency'), latency['averageMs'] == null ? '—' : '${latency['averageMs']} ms'),
          _metric(Icons.leak_remove_rounded, context.tr('packetLoss'), loss['lossPercent'] == null ? '—' : '${loss['lossPercent']}%'),
          _metric(Icons.download_for_offline_outlined, context.tr('downloadSpeed'), speed['mbps'] == null ? '—' : '${speed['mbps']} Mbps'),
        ],
      ),
    );
  }

  Map<String, dynamic> _details(String id) {
    for (final AuditCheckModel check in checks) {
      if (check.id == id) return check.details;
    }
    return const <String, dynamic>{};
  }

  Widget _metric(IconData icon, String label, String value) => Expanded(
        child: Card(
          elevation: 0,
          margin: const EdgeInsets.symmetric(horizontal: 3),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 6),
            child: Column(
              children: <Widget>[
                Icon(icon, size: 22),
                const SizedBox(height: 6),
                FittedBox(fit: BoxFit.scaleDown, child: Text(value, style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 17))),
                const SizedBox(height: 4),
                Text(label, textAlign: TextAlign.center, maxLines: 2, style: const TextStyle(fontSize: 11, height: 1.3)),
              ],
            ),
          ),
        ),
      );
}
