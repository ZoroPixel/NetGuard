import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/l10n/finding_copy.dart';
import '../../core/models/network_models.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import 'port_scan_controller.dart';

class PortScannerPage extends ConsumerStatefulWidget {
  const PortScannerPage({super.key, this.initialTarget, this.deviceName});
  final String? initialTarget;
  final String? deviceName;

  @override
  ConsumerState<PortScannerPage> createState() => _PortScannerPageState();
}

class _PortScannerPageState extends ConsumerState<PortScannerPage> {
  late final TextEditingController _targetController;
  final TextEditingController _startController = TextEditingController(text: '1');
  final TextEditingController _endController = TextEditingController(text: '1024');
  String _mode = 'quick';

  @override
  void initState() {
    super.initState();
    final PortScanState scan = ref.read(portScanControllerProvider);
    final String? gateway = ref.read(currentNetworkProvider).asData?.value?.gatewayIp;
    _targetController = TextEditingController(
      text: scan.running
          ? scan.target ?? widget.initialTarget ?? gateway ?? ''
          : widget.initialTarget ?? gateway ?? '',
    );
    if (!scan.running && widget.initialTarget != null && scan.target != widget.initialTarget) {
      // Never notify other provider listeners (including the mounted Settings tab) during build.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final PortScanState current = ref.read(portScanControllerProvider);
        if (!current.running && current.target != widget.initialTarget) {
          ref.read(portScanControllerProvider.notifier).clear(target: widget.initialTarget);
        }
      });
    }
    _mode = scan.running ? scan.mode : 'quick';
  }

  @override
  void dispose() {
    _targetController.dispose();
    _startController.dispose();
    _endController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final PortScanState storedState = ref.watch(portScanControllerProvider);
    // Do not flash another device's results or error during the post-frame target reset.
    final bool targetResetPending = widget.initialTarget != null &&
        !storedState.running &&
        storedState.target != widget.initialTarget;
    final PortScanState state = targetResetPending
        ? PortScanState(target: widget.initialTarget)
        : storedState;
    final PortScanController controller = ref.read(portScanControllerProvider.notifier);
    ref.listen<PortScanState>(portScanControllerProvider, (PortScanState? previous, PortScanState next) {
      if (previous != null && next.completionToken > previous.completionToken && next.errorCode == null) {
        showAppSnackBar(context, context.tr(next.cancelled ? 'scanCancelled' : 'scanSaved'));
      }
    });
    return Scaffold(
      appBar: AppBar(title: Text(widget.deviceName ?? context.tr('portScannerTitle'))),
      body: CustomScrollView(
        slivers: <Widget>[
          SliverPadding(
            padding: const EdgeInsets.all(16),
            sliver: SliverList(
              delegate: SliverChildListDelegate(<Widget>[
                TextField(
                  controller: _targetController,
                  enabled: !state.running,
                  keyboardType: TextInputType.number,
                  autocorrect: false,
                  decoration: InputDecoration(
                    labelText: context.tr('targetIp'),
                    prefixIcon: const Icon(Icons.lan_outlined),
                  ),
                  textDirection: TextDirection.ltr,
                ),
                const SizedBox(height: 8),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: TextButton.icon(
                    onPressed: state.running
                        ? null
                        : () {
                            final String? gateway = ref.read(currentNetworkProvider).asData?.value?.gatewayIp;
                            if (gateway != null) _targetController.text = gateway;
                          },
                    icon: const Icon(Icons.router_outlined),
                    label: Text(context.tr('gatewayTarget')),
                  ),
                ),
                const SizedBox(height: 8),
                Text(context.tr('scanMode'), style: Theme.of(context).textTheme.labelLarge),
                const SizedBox(height: 8),
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: SegmentedButton<String>(
                    segments: <ButtonSegment<String>>[
                      ButtonSegment<String>(value: 'quick', label: Text(context.tr('quick100'))),
                      ButtonSegment<String>(value: 'standard', label: Text(context.tr('standard1000'))),
                      ButtonSegment<String>(value: 'custom', label: Text(context.tr('customRange'))),
                    ],
                    selected: <String>{_mode},
                    onSelectionChanged: state.running
                        ? null
                        : (Set<String> selection) => setState(() => _mode = selection.first),
                  ),
                ),
                if (_mode == 'custom') ...<Widget>[
                  const SizedBox(height: 12),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          controller: _startController,
                          enabled: !state.running,
                          keyboardType: TextInputType.number,
                          decoration: InputDecoration(labelText: context.tr('startPort')),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextField(
                          controller: _endController,
                          enabled: !state.running,
                          keyboardType: TextInputType.number,
                          decoration: InputDecoration(labelText: context.tr('endPort')),
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 16),
                if (state.running)
                  FilledButton.tonalIcon(
                    onPressed: controller.cancel,
                    icon: const Icon(Icons.stop_rounded),
                    label: Text(context.tr('cancelScan')),
                  )
                else
                  FilledButton.icon(
                    onPressed: () => controller.start(
                      context: context,
                      target: _targetController.text,
                      mode: _mode,
                      startPort: int.tryParse(_startController.text),
                      endPort: int.tryParse(_endController.text),
                    ),
                    icon: const Icon(Icons.play_arrow_rounded),
                    label: Text(context.tr('startScan')),
                  ),
                if (state.errorCode != null || state.errorMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Card(
                      color: Theme.of(context).colorScheme.errorContainer,
                      child: Padding(
                        padding: const EdgeInsets.all(14),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(context.errorText(state.errorCode)),
                            if (kDebugMode && state.errorMessage?.trim().isNotEmpty == true) ...<Widget>[
                              const SizedBox(height: 8),
                              SelectableText(
                                <String>[
                                  if (state.errorCode != null) state.errorCode!,
                                  state.errorMessage!,
                                ].join('\n'),
                                textDirection: TextDirection.ltr,
                                style: const TextStyle(fontFamily: 'monospace', fontSize: 12, height: 1.35),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                if (state.running) ...<Widget>[
                  const SizedBox(height: 20),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(8),
                    child: LinearProgressIndicator(
                      value: state.total > 0 ? state.completed / state.total : null,
                      minHeight: 7,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(context.tr('portsScanned', <String, Object?>{'done': state.completed, 'total': state.total})),
                ],
                SectionTitle(
                  context.tr('openPortsFound', <String, Object?>{'count': state.results.length}),
                ),
                if (!state.running && state.hasResult && !state.cancelled && state.errorCode == null && state.results.isEmpty)
                  EmptyState(
                    icon: Icons.shield_outlined,
                    title: context.tr('noOpenPortsTitle'),
                    body: context.tr('noOpenPortsBody'),
                  ),
              ]),
            ),
          ),
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 32),
            sliver: SliverList(
              delegate: SliverChildBuilderDelegate(
                (BuildContext context, int index) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: PortResultCard(result: state.results[index]),
                ),
                childCount: state.results.length,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class PortResultCard extends StatelessWidget {
  const PortResultCard({super.key, required this.result});
  final PortResult result;

  @override
  Widget build(BuildContext context) {
    final FindingText copy = FindingCatalog.forPort(result.port, result.risk, context.l10n.isArabic);
    final bool canLookup = result.product?.isNotEmpty == true && result.version?.isNotEmpty == true;
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      clipBehavior: Clip.antiAlias,
      child: ExpansionTile(
        leading: CircleAvatar(
          backgroundColor: statusColor(context, result.risk).withValues(alpha: 0.12),
          child: Text(result.port.toString(), style: TextStyle(fontSize: 12, fontWeight: FontWeight.w800, color: statusColor(context, result.risk))),
        ),
        title: Text(result.service, style: const TextStyle(fontWeight: FontWeight.w700)),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Align(
            alignment: AlignmentDirectional.centerStart,
            child: StatusPill(status: result.risk, label: context.tr(result.risk)),
          ),
        ),
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 0, 18, 18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(copy.meaning, style: const TextStyle(height: 1.5)),
                const SizedBox(height: 8),
                Text('${context.tr('howRisky')}: ${copy.risk}', style: const TextStyle(height: 1.5)),
                const SizedBox(height: 8),
                Text('${context.tr('howToFix')}: ${copy.fix}', style: const TextStyle(height: 1.5)),
                if (result.product != null) ...<Widget>[
                  const Divider(height: 22),
                  Text('${result.product} ${result.version ?? ''}'.trim(), textDirection: TextDirection.ltr),
                ],
                const SizedBox(height: 8),
                Text(context.tr('banner'), style: Theme.of(context).textTheme.labelLarge),
                const SizedBox(height: 4),
                SelectableText(
                  result.banner?.isNotEmpty == true ? result.banner! : context.tr('noBanner'),
                  textDirection: result.banner != null ? TextDirection.ltr : null,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12, height: 1.4),
                ),
                if (canLookup) ...<Widget>[
                  const SizedBox(height: 12),
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: OutlinedButton.icon(
                      onPressed: () => showModalBottomSheet<void>(
                        context: context,
                        isScrollControlled: true,
                        showDragHandle: true,
                        builder: (_) => CveResultSheet(result: result),
                      ),
                      icon: const Icon(Icons.security_update_warning_outlined),
                      label: Text(context.tr('checkCves')),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class CveResultSheet extends ConsumerStatefulWidget {
  const CveResultSheet({super.key, required this.result});
  final PortResult result;

  @override
  ConsumerState<CveResultSheet> createState() => _CveResultSheetState();
}

class _CveResultSheetState extends ConsumerState<CveResultSheet> {
  late Future<List<CveItem>> _future;
  late bool _online;

  @override
  void initState() {
    super.initState();
    _online = ref.read(settingsProvider).cveEnabled;
    _future = _load();
  }

  Future<List<CveItem>> _load() => ref.read(cveServiceProvider).lookup(
        product: widget.result.product,
        version: widget.result.version,
        allowOnline: _online,
      );

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      child: SizedBox(
        height: MediaQuery.sizeOf(context).height * 0.72,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                context.tr('cvesFor', <String, Object?>{
                  'product': widget.result.product,
                  'version': widget.result.version,
                }),
                style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
              ),
              const SizedBox(height: 8),
              Text(
                context.tr(_online ? 'cvePrivacyHint' : 'cveOfflineOnly'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(height: 1.45),
              ),
              const SizedBox(height: 12),
              Expanded(
                child: FutureBuilder<List<CveItem>>(
                  future: _future,
                  builder: (BuildContext context, AsyncSnapshot<List<CveItem>> snapshot) {
                    if (snapshot.connectionState != ConnectionState.done) {
                      return const Center(child: CircularProgressIndicator());
                    }
                    if (snapshot.hasError) {
                      return EmptyState(
                        icon: Icons.cloud_off_rounded,
                        title: context.tr('error.cve_unavailable'),
                        body: context.tr('cvePrivacyHint'),
                        action: OutlinedButton(
                          onPressed: () => setState(() => _future = _load()),
                          child: Text(context.tr('retry')),
                        ),
                      );
                    }
                    final List<CveItem> items = snapshot.data ?? const <CveItem>[];
                    if (items.isEmpty) {
                      return EmptyState(
                        icon: Icons.verified_outlined,
                        title: context.tr('noCves'),
                        body: context.tr('cvePrivacyHint'),
                      );
                    }
                    return ListView.separated(
                      itemCount: items.length,
                      separatorBuilder: (_, __) => const SizedBox(height: 10),
                      itemBuilder: (BuildContext context, int index) {
                        final CveItem item = items[index];
                        final String summary = context.l10n.isArabic && item.summaryAr.isNotEmpty
                            ? item.summaryAr
                            : item.summaryEn;
                        return Card(
                          elevation: 0,
                          child: Padding(
                            padding: const EdgeInsets.all(14),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Row(
                                  children: <Widget>[
                                    Expanded(child: Text(item.id, style: const TextStyle(fontWeight: FontWeight.w800))),
                                    StatusPill(status: item.severity.toLowerCase(), label: item.severity),
                                  ],
                                ),
                                const SizedBox(height: 8),
                                Text(summary, textDirection: summary == item.summaryEn ? TextDirection.ltr : null),
                                if (context.l10n.isArabic && item.summaryAr.isEmpty)
                                  Padding(
                                    padding: const EdgeInsets.only(top: 8),
                                    child: Text(context.tr('cveNvdNote'), style: Theme.of(context).textTheme.bodySmall),
                                  ),
                                TextButton.icon(
                                  onPressed: () => launchUrl(Uri.parse(item.url), mode: LaunchMode.externalApplication),
                                  icon: const Icon(Icons.open_in_new_rounded),
                                  label: const Text('NVD'),
                                ),
                              ],
                            ),
                          ),
                        );
                      },
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
