import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';

final FutureProviderFamily<ScanComparison, (String, String)> scanComparisonProvider =
    FutureProvider.family<ScanComparison, (String, String)>((Ref ref, (String, String) ids) {
  return ref.watch(appDatabaseProvider).compareScans(ids.$1, ids.$2);
});

class CompareScansPage extends ConsumerWidget {
  const CompareScansPage({super.key, required this.older, required this.newer});
  final ScanRecord older;
  final ScanRecord newer;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final AsyncValue<ScanComparison> comparison = ref.watch(scanComparisonProvider((older.id, newer.id)));
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('compareScans'))),
      body: comparison.when(
        loading: () => const ListSkeleton(),
        error: (_, __) => FriendlyError(message: context.tr('errorGeneric')),
        data: (ScanComparison result) {
          final bool unchanged = result.newDevices.isEmpty && result.missingDevices.isEmpty && result.portChanges.isEmpty;
          return ListView(
            padding: const EdgeInsets.all(16),
            children: <Widget>[
              _RangeCard(label: context.tr('olderScan'), scan: older),
              _RangeCard(label: context.tr('newerScan'), scan: newer),
              if (unchanged)
                EmptyState(
                  icon: Icons.compare_arrows_rounded,
                  title: context.tr('noChanges'),
                  body: '${older.networkName} • ${context.tr('scanType.${older.scanType}')}',
                )
              else ...<Widget>[
                SectionTitle('${context.tr('newDevices')} (${result.newDevices.length})'),
                ...result.newDevices.map((DeviceSnapshot device) => _DeviceDiffTile(device: device, added: true)),
                SectionTitle('${context.tr('missingDevices')} (${result.missingDevices.length})'),
                if (result.missingDevices.isEmpty) Text(context.tr('none')),
                ...result.missingDevices.map((DeviceSnapshot device) => _DeviceDiffTile(device: device, added: false)),
                SectionTitle('${context.tr('portChanges')} (${result.portChanges.length})'),
                if (result.portChanges.isEmpty) Text(context.tr('none')),
                ...result.portChanges.map(
                  (PortChange change) => Card(
                    elevation: 0,
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(change.ip, textDirection: TextDirection.ltr, style: const TextStyle(fontWeight: FontWeight.w800)),
                          if (change.newPorts.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 8),
                            Text('${context.tr('newOpenPorts')}: ${change.newPorts.join(', ')}', style: const TextStyle(color: Color(0xFFD07A12))),
                          ],
                          if (change.closedPorts.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 6),
                            Text('${context.tr('closedPorts')}: ${change.closedPorts.join(', ')}', style: const TextStyle(color: Color(0xFF16855B))),
                          ],
                        ],
                      ),
                    ),
                  ),
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}

class _RangeCard extends StatelessWidget {
  const _RangeCard({required this.label, required this.scan});
  final String label;
  final ScanRecord scan;

  @override
  Widget build(BuildContext context) {
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 8),
      child: ListTile(
        leading: const Icon(Icons.schedule_rounded),
        title: Text(label),
        subtitle: Text('${scan.networkName} • ${formatDateTime(context, scan.scannedAt)}'),
      ),
    );
  }
}

class _DeviceDiffTile extends StatelessWidget {
  const _DeviceDiffTile({required this.device, required this.added});
  final DeviceSnapshot device;
  final bool added;

  @override
  Widget build(BuildContext context) {
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 6),
      child: ListTile(
        leading: Icon(added ? Icons.add_circle_outline_rounded : Icons.remove_circle_outline_rounded,
            color: added ? const Color(0xFFD07A12) : const Color(0xFF16855B)),
        title: Text(device.hostname?.isNotEmpty == true ? device.hostname! : device.ip),
        subtitle: Text('${device.ip} • ${device.vendor} • ${device.openPorts.join(', ')}'),
      ),
    );
  }
}
