import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/network_models.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import 'router_check_controller.dart';

class RouterCheckPage extends ConsumerStatefulWidget {
  const RouterCheckPage({super.key});

  @override
  ConsumerState<RouterCheckPage> createState() => _RouterCheckPageState();
}

class _RouterCheckPageState extends ConsumerState<RouterCheckPage> {
  static const List<String> _order = <String>[
    'router.admin_http',
    'router.default_credentials',
    'router.telnet',
    'router.ftp',
    'router.ssh',
    'router.upnp',
    'router.firmware',
  ];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(routerCheckControllerProvider.notifier).loadLatest();
    });
  }

  Future<void> _confirmCredentials() async {
    bool acknowledged = false;
    final bool confirmed = await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (BuildContext dialogContext) => StatefulBuilder(
            builder: (BuildContext context, StateSetter setDialogState) => AlertDialog(
              icon: Icon(Icons.password_rounded, color: Theme.of(context).colorScheme.error),
              title: Text(context.tr('defaultCredWarningTitle')),
              content: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(context.tr('defaultCredWarningBody'), style: const TextStyle(height: 1.5)),
                    const SizedBox(height: 12),
                    CheckboxListTile(
                      value: acknowledged,
                      contentPadding: EdgeInsets.zero,
                      controlAffinity: ListTileControlAffinity.leading,
                      onChanged: (bool? value) => setDialogState(() => acknowledged = value ?? false),
                      title: Text(context.tr('defaultCredConfirmCheckbox')),
                    ),
                  ],
                ),
              ),
              actions: <Widget>[
                TextButton(
                  onPressed: () => Navigator.pop(dialogContext, false),
                  child: Text(context.tr('cancel')),
                ),
                FilledButton(
                  onPressed: acknowledged ? () => Navigator.pop(dialogContext, true) : null,
                  child: Text(context.tr('defaultCredConfirmAction')),
                ),
              ],
            ),
          ),
        ) ??
        false;
    if (confirmed && mounted) {
      await ref.read(routerCheckControllerProvider.notifier).startCredentials(context, confirmed: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final RouterCheckState state = ref.watch(routerCheckControllerProvider);
    final RouterCheckController controller = ref.read(routerCheckControllerProvider.notifier);
    final List<AuditCheckModel> checks = state.checks.values.toList()
      ..sort((AuditCheckModel a, AuditCheckModel b) {
        final int left = _order.indexOf(a.id);
        final int right = _order.indexOf(b.id);
        return (left < 0 ? 99 : left).compareTo(right < 0 ? 99 : right);
      });
    final String? gateway = ref.watch(currentNetworkProvider).asData?.value?.gatewayIp;
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('routerSecurityTitle'))),
      body: state.loading
          ? const ListSkeleton()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: <Widget>[
                Card(
                  elevation: 0,
                  color: Theme.of(context).colorScheme.secondaryContainer.withValues(alpha: 0.45),
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text('${context.tr('gateway')}: ${gateway ?? '—'}', textDirection: TextDirection.ltr),
                        const SizedBox(height: 6),
                        Text(context.tr('routerOnlyNote'), style: const TextStyle(height: 1.45)),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                if (state.running)
                  FilledButton.tonalIcon(
                    onPressed: controller.cancel,
                    icon: const Icon(Icons.stop_rounded),
                    label: Text(context.tr('cancelScan')),
                  )
                else ...<Widget>[
                  FilledButton.icon(
                    onPressed: () => controller.startBase(context),
                    icon: const Icon(Icons.fact_check_outlined),
                    label: Text(context.tr('runRouterCheck')),
                  ),
                  const SizedBox(height: 10),
                  OutlinedButton.icon(
                    onPressed: _confirmCredentials,
                    icon: const Icon(Icons.password_rounded),
                    label: Text(context.tr('defaultCredentials')),
                  ),
                ],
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
                  Text(
                    state.mode == 'credentials'
                        ? '${context.tr('checkingDefaults')} ${context.tr('attemptOf', <String, Object?>{'done': state.completed, 'total': state.total})}'
                        : '${context.tr('loading')} ${context.tr('progressOf', <String, Object?>{'done': state.completed, 'total': state.total})}',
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
                if (checks.isEmpty && !state.running)
                  EmptyState(
                    icon: Icons.router_outlined,
                    title: context.tr('routerSecurityTitle'),
                    body: context.tr('routerOnlyNote'),
                  )
                else
                  ...checks.map((AuditCheckModel check) => AuditCheckCard(check: check)),
              ],
            ),
    );
  }
}
