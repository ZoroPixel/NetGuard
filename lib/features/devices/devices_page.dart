import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import 'device_detail_page.dart';
import 'device_scan_controller.dart';

class DevicesPage extends ConsumerStatefulWidget {
  const DevicesPage({super.key});

  @override
  ConsumerState<DevicesPage> createState() => _DevicesPageState();
}

class _DevicesPageState extends ConsumerState<DevicesPage> with AutomaticKeepAliveClientMixin {
  String _query = '';
  String _filter = 'all';

  @override
  bool get wantKeepAlive => true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(deviceScanControllerProvider.notifier).loadDevices();
    });
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final DeviceScanState state = ref.watch(deviceScanControllerProvider);
    final DeviceScanController controller = ref.read(deviceScanControllerProvider.notifier);
    final List<DeviceRecord> filtered = state.devices.where((DeviceRecord device) {
      if (_filter == 'trusted' && !device.isTrusted) return false;
      if (_filter == 'unknown' && device.isTrusted) return false;
      if (_filter == 'new' && !device.isNew) return false;
      final String haystack = '${device.displayName} ${device.hostname ?? ''} ${device.ip} ${device.vendor}'.toLowerCase();
      return haystack.contains(_query.trim().toLowerCase());
    }).toList();

    return Scaffold(
      appBar: AppBar(
        title: Text(context.tr('devicesTitle')),
        actions: <Widget>[
          if (state.running)
            TextButton.icon(
              onPressed: controller.cancel,
              icon: const Icon(Icons.stop_circle_outlined),
              label: Text(context.tr('cancel')),
            )
          else
            IconButton(
              tooltip: context.tr('discoverDevices'),
              onPressed: () => controller.start(context),
              icon: const Icon(Icons.radar_rounded),
            ),
        ],
      ),
      body: Column(
        children: <Widget>[
          if (state.running) _ScanProgress(state: state),
          if (state.errorCode != null || state.errorMessage != null)
            MaterialBanner(
              content: Text(
                context.errorText(state.errorCode),
              ),
              leading: const Icon(Icons.error_outline_rounded),
              actions: <Widget>[
                TextButton(
                  onPressed: () => controller.loadDevices(),
                  child: Text(context.tr('retry')),
                ),
              ],
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 10, 16, 4),
            child: TextField(
              onChanged: (String value) => setState(() => _query = value),
              decoration: InputDecoration(
                hintText: context.tr('searchDevices'),
                prefixIcon: const Icon(Icons.search_rounded),
                isDense: true,
              ),
            ),
          ),
          SizedBox(
            height: 52,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
              children: <Widget>[
                for (final (String id, String label) in <(String, String)>[
                  ('all', 'filterAll'),
                  ('trusted', 'filterTrusted'),
                  ('unknown', 'filterUnknown'),
                  ('new', 'filterNew'),
                ]) ...<Widget>[
                  ChoiceChip(
                    label: Text(context.tr(label)),
                    selected: _filter == id,
                    onSelected: (_) => setState(() => _filter = id),
                  ),
                  const SizedBox(width: 8),
                ],
              ],
            ),
          ),
          Expanded(
            child: state.loading
                ? const ListSkeleton()
                : RefreshIndicator(
                    onRefresh: () => controller.start(context),
                    child: filtered.isEmpty
                        ? LayoutBuilder(
                            builder: (BuildContext context, BoxConstraints constraints) => SingleChildScrollView(
                              physics: const AlwaysScrollableScrollPhysics(),
                              child: SizedBox(
                                height: constraints.maxHeight,
                                child: EmptyState(
                                  icon: Icons.devices_other_rounded,
                                  title: context.tr('noDevicesTitle'),
                                  body: context.tr('noDevicesBody'),
                                  action: state.running
                                      ? null
                                      : FilledButton.icon(
                                          onPressed: () => controller.start(context),
                                          icon: const Icon(Icons.radar_rounded),
                                          label: Text(context.tr('discoverDevices')),
                                        ),
                                ),
                              ),
                            ),
                          )
                        : ListView.separated(
                            physics: const AlwaysScrollableScrollPhysics(),
                            padding: const EdgeInsets.fromLTRB(16, 4, 16, 96),
                            itemCount: filtered.length,
                            separatorBuilder: (_, __) => const SizedBox(height: 8),
                            itemBuilder: (BuildContext context, int index) => _DeviceCard(device: filtered[index]),
                          ),
                  ),
          ),
        ],
      ),
      floatingActionButton: state.running || state.devices.isEmpty
          ? null
          : FloatingActionButton.extended(
              onPressed: () => controller.start(context),
              icon: const Icon(Icons.radar_rounded),
              label: Text(context.tr('scanNetwork')),
            ),
    );
  }
}

class _ScanProgress extends StatelessWidget {
  const _ScanProgress({required this.state});
  final DeviceScanState state;

  @override
  Widget build(BuildContext context) {
    final double? progress = state.total > 0 ? state.completed / state.total : null;
    return Container(
      color: Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.35),
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 12),
      child: Column(
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  '${context.tr('scanningDevices')} ${context.tr('progressOf', <String, Object?>{'done': state.completed, 'total': state.total})}',
                  style: Theme.of(context).textTheme.labelLarge,
                ),
              ),
              Text(context.tr('devicesFound', <String, Object?>{'count': state.devices.length})),
            ],
          ),
          const SizedBox(height: 8),
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: LinearProgressIndicator(value: progress, minHeight: 6),
          ),
        ],
      ),
    );
  }
}

class _DeviceCard extends ConsumerWidget {
  const _DeviceCard({required this.device});
  final DeviceRecord device;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final String? phoneIp = ref.watch(currentNetworkProvider).asData?.value?.phoneIp;
    final IconData icon = switch (device.deviceType) {
      'router' => Icons.router_outlined,
      'phone' => Icons.smartphone_rounded,
      'tv' => Icons.tv_rounded,
      'camera' => Icons.videocam_outlined,
      'printer' => Icons.print_outlined,
      'pc' => Icons.computer_rounded,
      _ => Icons.device_unknown_rounded,
    };
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        leading: CircleAvatar(
          backgroundColor: device.isTrusted
              ? Theme.of(context).colorScheme.primaryContainer
              : Theme.of(context).colorScheme.surfaceContainerHighest,
          child: Icon(icon),
        ),
        title: Row(
          children: <Widget>[
            Expanded(child: Text(device.displayName, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700))),
            if (device.isNew) ...<Widget>[const SizedBox(width: 6), StatusPill(status: 'warn', label: context.tr('newDevice'))],
          ],
        ),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text('${device.ip} • ${context.tr('deviceType.${device.deviceType}')}'),
              const SizedBox(height: 4),
              Text(
                device.openPorts.isEmpty
                    ? device.vendor
                    : '${device.vendor} • ${context.tr('openPorts')}: ${device.openPorts.take(6).join(', ')}',
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              if (device.isTrusted || device.deviceType == 'router' || device.ip == phoneIp) ...<Widget>[
                const SizedBox(height: 6),
                Wrap(
                  spacing: 5,
                  children: <Widget>[
                    if (device.isTrusted) StatusPill(status: 'pass', label: context.tr('trusted')),
                    if (device.deviceType == 'router') StatusPill(status: 'info', label: context.tr('router')),
                    if (device.ip == phoneIp) StatusPill(status: 'info', label: context.tr('thisPhone')),
                  ],
                ),
              ],
            ],
          ),
        ),
        trailing: const Icon(Icons.chevron_right_rounded),
        onTap: () async {
          await Navigator.of(context).push<void>(
            MaterialPageRoute<void>(builder: (_) => DeviceDetailPage(device: device)),
          );
          unawaited(ref.read(deviceScanControllerProvider.notifier).loadDevices());
          ref.read(localDataRevisionProvider.notifier).state++;
        },
      ),
    );
  }
}
