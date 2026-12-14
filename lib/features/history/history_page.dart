import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import 'compare_scans_page.dart';
import 'scan_detail_page.dart';

class HistoryPage extends ConsumerStatefulWidget {
  const HistoryPage({super.key});

  @override
  ConsumerState<HistoryPage> createState() => _HistoryPageState();
}

class _HistoryPageState extends ConsumerState<HistoryPage> {
  String _type = 'all';
  bool _comparing = false;
  final Set<String> _selected = <String>{};

  void _compare(List<ScanRecord> scans) {
    final List<ScanRecord> chosen = scans.where((ScanRecord scan) => _selected.contains(scan.id)).toList()
      ..sort((ScanRecord a, ScanRecord b) => a.scannedAt.compareTo(b.scannedAt));
    bool complete(ScanRecord scan) =>
        scan.summary['started'] != true && scan.summary['cancelled'] != true && !scan.summary.containsKey('error');
    if (chosen.length != 2 ||
        chosen[0].scanType != chosen[1].scanType ||
        chosen[0].networkKey != chosen[1].networkKey ||
        !chosen.every(complete) ||
        (chosen[0].scanType == 'ports' && chosen[0].target != chosen[1].target) ||
        !<String>{'devices', 'ports'}.contains(chosen[0].scanType)) {
      showAppSnackBar(context, context.tr('selectTwoCompleted'));
      return;
    }
    Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (_) => CompareScansPage(older: chosen[0], newer: chosen[1]),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final AsyncValue<List<ScanRecord>> history = ref.watch(scanHistoryProvider);
    final List<ScanRecord> all = history.asData?.value ?? const <ScanRecord>[];
    final List<ScanRecord> scans = _type == 'all' ? all : all.where((ScanRecord scan) => scan.scanType == _type).toList();
    return Scaffold(
      appBar: AppBar(
        title: Text(context.tr('historyTitle')),
        actions: <Widget>[
          TextButton.icon(
            onPressed: () => setState(() {
              _comparing = !_comparing;
              _selected.clear();
            }),
            icon: Icon(_comparing ? Icons.close_rounded : Icons.compare_arrows_rounded),
            label: Text(context.tr(_comparing ? 'cancel' : 'compare')),
          ),
        ],
      ),
      floatingActionButton: _comparing
          ? FloatingActionButton.extended(
              onPressed: _selected.length == 2 ? () => _compare(all) : null,
              icon: const Icon(Icons.compare_arrows_rounded),
              label: Text(context.tr('compareScans')),
            )
          : null,
      body: Column(
        children: <Widget>[
          SizedBox(
            height: 54,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 7),
              children: <Widget>[
                for (final String type in <String>['all', 'devices', 'ports', 'router', 'wifi', 'dns']) ...<Widget>[
                  ChoiceChip(
                    selected: _type == type,
                    label: Text(context.tr(type == 'all' ? 'all' : 'scanType.$type')),
                    onSelected: (_) => setState(() {
                      _type = type;
                      _selected.clear();
                    }),
                  ),
                  const SizedBox(width: 8),
                ],
              ],
            ),
          ),
          if (_comparing)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: Text(context.tr('selectTwoCompleted'), style: Theme.of(context).textTheme.bodySmall),
              ),
            ),
          Expanded(
            child: history.when(
              loading: () => const ListSkeleton(),
              error: (_, __) => FriendlyError(
                message: context.tr('errorGeneric'),
                onRetry: () => ref.invalidate(scanHistoryProvider),
              ),
              data: (_) => RefreshIndicator(
                onRefresh: () async => ref.invalidate(scanHistoryProvider),
                child: scans.isEmpty
                    ? LayoutBuilder(
                        builder: (BuildContext context, BoxConstraints constraints) => SingleChildScrollView(
                          physics: const AlwaysScrollableScrollPhysics(),
                          child: SizedBox(
                            height: constraints.maxHeight,
                            child: EmptyState(
                              icon: Icons.history_rounded,
                              title: context.tr('noHistoryTitle'),
                              body: context.tr('noHistoryBody'),
                            ),
                          ),
                        ),
                      )
                    : ListView.separated(
                        physics: const AlwaysScrollableScrollPhysics(),
                        padding: const EdgeInsets.fromLTRB(16, 6, 16, 96),
                        itemCount: scans.length,
                        separatorBuilder: (_, __) => const SizedBox(height: 8),
                        itemBuilder: (BuildContext context, int index) {
                          final ScanRecord scan = scans[index];
                          final bool selected = _selected.contains(scan.id);
                          return Card(
                            elevation: 0,
                            margin: EdgeInsets.zero,
                            color: selected ? Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.55) : null,
                            child: ListTile(
                              contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
                              leading: _comparing
                                  ? Checkbox(
                                      value: selected,
                                      onChanged: (_) => setState(() {
                                        if (selected) {
                                          _selected.remove(scan.id);
                                        } else {
                                          if (_selected.length >= 2) _selected.remove(_selected.first);
                                          _selected.add(scan.id);
                                        }
                                      }),
                                    )
                                  : CircleAvatar(child: Icon(_iconFor(scan.scanType))),
                              title: Row(
                                children: <Widget>[
                                  Expanded(child: Text(context.tr('scanType.${scan.scanType}'), style: const TextStyle(fontWeight: FontWeight.w700))),
                                  if (scan.summary['background'] == true)
                                    StatusPill(status: 'info', label: context.tr('backgroundScan')),
                                ],
                              ),
                              subtitle: Padding(
                                padding: const EdgeInsets.only(top: 5),
                                child: Text(
                                  '${scan.networkName} • ${formatDateTime(context, scan.scannedAt)}'
                                  '${scan.target != null ? '\n${context.tr('targetIp')}: ${scan.target}' : ''}'
                                  '${scan.scanType == 'devices' ? '\n${context.tr('devicesFound', <String, Object?>{'count': scan.deviceCount})}' : ''}',
                                ),
                              ),
                              isThreeLine: scan.target != null || scan.scanType == 'devices',
                              trailing: _comparing ? null : const Icon(Icons.chevron_right_rounded),
                              onTap: () {
                                if (_comparing) {
                                  setState(() {
                                    if (selected) {
                                      _selected.remove(scan.id);
                                    } else {
                                      if (_selected.length >= 2) _selected.remove(_selected.first);
                                      _selected.add(scan.id);
                                    }
                                  });
                                } else {
                                  Navigator.of(context).push<void>(
                                    MaterialPageRoute<void>(builder: (_) => ScanDetailPage(scanId: scan.id)),
                                  );
                                }
                              },
                            ),
                          );
                        },
                      ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  static IconData _iconFor(String type) => switch (type) {
        'devices' => Icons.devices_other_rounded,
        'ports' => Icons.lan_rounded,
        'router' => Icons.router_outlined,
        'wifi' => Icons.wifi_lock_rounded,
        'dns' => Icons.dns_rounded,
        _ => Icons.history_rounded,
      };
}
