import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/models/network_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import '../devices/device_scan_controller.dart';
import '../dns/dns_integrity_controller.dart';
import '../ports/port_scan_controller.dart';
import '../ports/port_scan_page.dart';
import '../router/router_check_controller.dart';
import '../wifi/wifi_audit_controller.dart';

final FutureProviderFamily<ScanDetailsBundle, String> scanDetailsProvider =
    FutureProvider.family<ScanDetailsBundle, String>((Ref ref, String scanId) {
  return ref.watch(appDatabaseProvider).getScanDetails(scanId);
});

class ScanDetailPage extends ConsumerStatefulWidget {
  const ScanDetailPage({super.key, required this.scanId});
  final String scanId;

  @override
  ConsumerState<ScanDetailPage> createState() => _ScanDetailPageState();
}

class _ScanDetailPageState extends ConsumerState<ScanDetailPage> {
  bool _exporting = false;

  Future<void> _export({required bool pdf}) async {
    setState(() => _exporting = true);
    try {
      final exporter = ref.read(reportExporterProvider);
      if (pdf) {
        await exporter.sharePdf(widget.scanId);
      } else {
        await exporter.shareJson(widget.scanId);
      }
    } catch (_) {
      if (mounted) showAppSnackBar(context, context.tr('errorGeneric'), error: true);
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _delete() async {
    final bool active = ref.read(deviceScanControllerProvider).running &&
            ref.read(deviceScanControllerProvider).scanId == widget.scanId ||
        ref.read(portScanControllerProvider).running && ref.read(portScanControllerProvider).scanId == widget.scanId ||
        ref.read(routerCheckControllerProvider).running && ref.read(routerCheckControllerProvider).scanId == widget.scanId ||
        ref.read(wifiAuditControllerProvider).running && ref.read(wifiAuditControllerProvider).scanId == widget.scanId ||
        ref.read(dnsAuditControllerProvider).running && ref.read(dnsAuditControllerProvider).scanId == widget.scanId;
    if (active) {
      showAppSnackBar(context, context.tr('error.SCAN_IN_PROGRESS'), error: true);
      return;
    }
    final bool confirmed = await showDialog<bool>(
          context: context,
          builder: (BuildContext dialogContext) => AlertDialog(
            title: Text(dialogContext.tr('deleteScan')),
            content: Text(dialogContext.tr('deleteScanConfirm')),
            actions: <Widget>[
              TextButton(onPressed: () => Navigator.pop(dialogContext, false), child: Text(dialogContext.tr('cancel'))),
              FilledButton(onPressed: () => Navigator.pop(dialogContext, true), child: Text(dialogContext.tr('delete'))),
            ],
          ),
        ) ??
        false;
    if (!confirmed) return;
    await ref.read(appDatabaseProvider).deleteScan(widget.scanId);
    ref.read(localDataRevisionProvider.notifier).state++;
    if (mounted) Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    final AsyncValue<ScanDetailsBundle> details = ref.watch(scanDetailsProvider(widget.scanId));
    return Scaffold(
      appBar: AppBar(
        title: Text(context.tr('scanDetails')),
        actions: <Widget>[
          if (_exporting)
            const Padding(padding: EdgeInsets.all(16), child: SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2)))
          else
            PopupMenuButton<String>(
              onSelected: (String value) {
                if (value == 'pdf') _export(pdf: true);
                if (value == 'json') _export(pdf: false);
                if (value == 'delete') _delete();
              },
              itemBuilder: (BuildContext context) => <PopupMenuEntry<String>>[
                PopupMenuItem<String>(value: 'pdf', child: ListTile(leading: const Icon(Icons.picture_as_pdf_outlined), title: Text(context.tr('exportPdf')))),
                PopupMenuItem<String>(value: 'json', child: ListTile(leading: const Icon(Icons.data_object_rounded), title: Text(context.tr('exportJson')))),
                const PopupMenuDivider(),
                PopupMenuItem<String>(value: 'delete', child: ListTile(leading: const Icon(Icons.delete_outline_rounded), title: Text(context.tr('deleteScan')))),
              ],
            ),
        ],
      ),
      body: details.when(
        loading: () => const ListSkeleton(),
        error: (_, __) => FriendlyError(message: context.tr('errorGeneric')),
        data: (ScanDetailsBundle bundle) => ListView(
          padding: const EdgeInsets.all(16),
          children: <Widget>[
            Card(
              elevation: 0,
              color: Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.45),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(context.tr('scanType.${bundle.scan.scanType}'), style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800)),
                    const SizedBox(height: 8),
                    Text(bundle.scan.networkName),
                    Text(formatDateTime(context, bundle.scan.scannedAt)),
                    if (bundle.scan.target != null) Text('${context.tr('targetIp')}: ${bundle.scan.target}', textDirection: TextDirection.ltr),
                    if (bundle.scan.summary['started'] == true)
                      StatusPill(status: 'inconclusive', label: context.tr('scanInProgress')),
                    if (bundle.scan.summary['error'] != null)
                      Padding(
                        padding: const EdgeInsets.only(top: 8),
                        child: StatusPill(
                          status: 'warn',
                          label: context.errorText(bundle.scan.summary['error']?.toString()),
                        ),
                      ),
                    if (bundle.scan.summary['cancelled'] == true)
                      Padding(
                        padding: const EdgeInsets.only(top: 8),
                        child: StatusPill(status: 'warn', label: context.tr('scanCancelled')),
                      ),
                  ],
                ),
              ),
            ),
            if (bundle.checks.isNotEmpty) ...<Widget>[
              SectionTitle(context.tr('seeDetails')),
              ...bundle.checks.map((StoredCheck check) => AuditCheckCard(check: check.toAuditCheck())),
            ],
            if (bundle.devices.isNotEmpty) ...<Widget>[
              SectionTitle('${context.tr('devicesTitle')} (${bundle.devices.length})'),
              ...bundle.devices.map(
                (DeviceSnapshot device) => Card(
                  elevation: 0,
                  margin: const EdgeInsets.only(bottom: 6),
                  child: ListTile(
                    leading: const Icon(Icons.device_unknown_rounded),
                    title: Text(device.hostname?.isNotEmpty == true ? device.hostname! : device.ip),
                    subtitle: Text('${device.ip} • ${device.vendor}\n${context.tr('openPorts')}: ${device.openPorts.isEmpty ? '—' : device.openPorts.join(', ')}'),
                    isThreeLine: true,
                  ),
                ),
              ),
            ],
            if (bundle.ports.isNotEmpty) ...<Widget>[
              SectionTitle(context.tr('openPortsFound', <String, Object?>{'count': bundle.ports.length})),
              ...bundle.ports.map(
                (StoredPortResult port) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: PortResultCard(
                    result: PortResult(
                      port: port.port,
                      service: port.service,
                      risk: port.risk,
                      banner: port.banner,
                      product: port.product,
                      version: port.version,
                    ),
                  ),
                ),
              ),
            ],
            if (bundle.checks.isEmpty && bundle.devices.isEmpty && bundle.ports.isEmpty)
              EmptyState(icon: Icons.inbox_outlined, title: context.tr('noResults'), body: context.tr('noOpenPortsBody')),
          ],
        ),
      ),
    );
  }
}
