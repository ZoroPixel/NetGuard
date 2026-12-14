import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';
import '../dns/dns_integrity_page.dart';
import 'blocklist_sources_page.dart';
import 'protection_controller.dart';

class ProtectionPage extends ConsumerStatefulWidget {
  const ProtectionPage({super.key});

  @override
  ConsumerState<ProtectionPage> createState() => _ProtectionPageState();
}

class _ProtectionPageState extends ConsumerState<ProtectionPage> with AutomaticKeepAliveClientMixin {
  final TextEditingController _domainController = TextEditingController();
  late final TextEditingController _dohController;
  String _ruleType = 'allow';

  @override
  bool get wantKeepAlive => true;

  @override
  void initState() {
    super.initState();
    _dohController = TextEditingController(text: ref.read(settingsProvider).customDohUrl);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(protectionControllerProvider.notifier).initialize();
    });
  }

  @override
  void dispose() {
    _domainController.dispose();
    _dohController.dispose();
    super.dispose();
  }

  Future<void> _guard(Future<void> Function() action) async {
    try {
      await action();
    } catch (error) {
      if (!mounted) return;
      final AppPlatformError details = describePlatformError(error);
      showAppSnackBar(context, context.errorText(details.code), error: true);
    }
  }

  Future<void> _addRule() => _guard(() async {
        final String? error = await ref.read(protectionControllerProvider.notifier).addRule(_domainController.text, _ruleType);
        if (!mounted) return;
        if (error != null) {
          showAppSnackBar(context, context.tr(error), error: true);
        } else {
          _domainController.clear();
        }
      });

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final ProtectionState state = ref.watch(protectionControllerProvider);
    final ProtectionController controller = ref.read(protectionControllerProvider.notifier);
    final AppSettings settings = ref.watch(settingsProvider);
    ref.listen<ProtectionState>(protectionControllerProvider, (ProtectionState? previous, ProtectionState next) {
      if (next.revoked && previous?.revoked != true) {
        showAppSnackBar(context, context.tr('vpnRevoked'), error: true);
      }
    });
    final List<FilterRule> rules = _ruleType == 'allow' ? state.allowlist : state.blocklist;
    return Scaffold(
      appBar: AppBar(
        title: Text(context.tr('protectionTitle')),
        actions: <Widget>[
          IconButton(
            tooltip: context.tr('openVpnSettings'),
            onPressed: () => ref.read(platformServiceProvider).openVpnSettings(),
            icon: const Icon(Icons.settings_applications_outlined),
          ),
        ],
      ),
      body: state.loading
          ? const ListSkeleton()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: <Widget>[
                Card(
                  elevation: 0,
                  color: state.running
                      ? Theme.of(context).colorScheme.primaryContainer
                      : Theme.of(context).colorScheme.surfaceContainerHighest.withValues(alpha: 0.55),
                  child: Padding(
                    padding: const EdgeInsets.all(18),
                    child: Column(
                      children: <Widget>[
                        Row(
                          children: <Widget>[
                            Icon(state.running ? Icons.shield_rounded : Icons.shield_outlined, size: 38),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    context.tr(state.running ? 'protectionActive' : 'protectionInactive'),
                                    style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
                                  ),
                                  Text(context.tr('localVpnOnly'), style: Theme.of(context).textTheme.bodySmall),
                                ],
                              ),
                            ),
                            if (state.busy)
                              const SizedBox(width: 26, height: 26, child: CircularProgressIndicator(strokeWidth: 2))
                            else
                              Switch(value: state.running, onChanged: (bool value) => controller.toggle(context, value)),
                          ],
                        ),
                        if (state.vpnConflict) ...<Widget>[
                          const Divider(height: 22),
                          Text(context.tr('error.VPN_ALREADY_ACTIVE')),
                        ],
                        if (state.syncing) const LinearProgressIndicator(minHeight: 3),
                      ],
                    ),
                  ),
                ),
                if (state.errorCode != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 10),
                    child: Text(
                      context.errorText(state.errorCode),
                      style: TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
                  ),
                const SizedBox(height: 12),
                Card(
                  elevation: 0,
                  child: ListTile(
                    leading: const Icon(Icons.block_rounded, size: 32),
                    title: Text(state.blockedTotal.toString(), style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w900)),
                    subtitle: Text('${context.tr('blockedRequests')} • ${context.tr('domainCount', <String, Object?>{'count': state.ruleCount})}'),
                    trailing: TextButton(onPressed: () => _guard(controller.resetCounter), child: Text(context.tr('resetCounter'))),
                  ),
                ),
                SectionTitle(context.tr('upstream')),
                DropdownButtonFormField<String>(
                  value: settings.dnsUpstream,
                  decoration: InputDecoration(labelText: context.tr('upstream')),
                  items: <DropdownMenuItem<String>>[
                    const DropdownMenuItem<String>(value: 'cloudflare', child: Text('Cloudflare • 1.1.1.1')),
                    const DropdownMenuItem<String>(value: 'google', child: Text('Google DNS')),
                    const DropdownMenuItem<String>(value: 'quad9', child: Text('Quad9 • 9.9.9.9')),
                    DropdownMenuItem<String>(value: 'custom', child: Text(context.tr('customDoh'))),
                  ],
                  onChanged: state.busy
                      ? null
                      : (String? value) {
                          if (value != null) _guard(() => controller.changeUpstream(value));
                        },
                ),
                if (settings.dnsUpstream == 'custom') ...<Widget>[
                  const SizedBox(height: 10),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          controller: _dohController,
                          keyboardType: TextInputType.url,
                          autocorrect: false,
                          textDirection: TextDirection.ltr,
                          decoration: InputDecoration(
                            labelText: context.tr('customDoh'),
                            hintText: context.tr('customDohHint'),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilledButton(
                        onPressed: () => _guard(
                          () => controller.changeUpstream('custom', customUrl: _dohController.text.trim()),
                        ),
                        child: Text(context.tr('save')),
                      ),
                    ],
                  ),
                ],
                Card(
                  margin: const EdgeInsets.only(top: 16),
                  elevation: 0,
                  child: ListTile(
                    leading: const Icon(Icons.playlist_add_check_circle_outlined),
                    title: Text(context.tr('blocklistSources')),
                    subtitle: Text(context.tr('starterList')),
                    trailing: const Icon(Icons.chevron_right_rounded),
                    onTap: () => Navigator.of(context).push<void>(
                      MaterialPageRoute<void>(builder: (_) => const BlocklistSourcesPage()),
                    ),
                  ),
                ),
                SectionTitle(context.tr('customRules')),
                Text(context.tr('allowWins'), style: Theme.of(context).textTheme.bodySmall?.copyWith(height: 1.45)),
                const SizedBox(height: 10),
                SegmentedButton<String>(
                  segments: <ButtonSegment<String>>[
                    ButtonSegment<String>(value: 'allow', label: Text(context.tr('allowlist')), icon: const Icon(Icons.check_circle_outline)),
                    ButtonSegment<String>(value: 'block', label: Text(context.tr('blocklist')), icon: const Icon(Icons.block_outlined)),
                  ],
                  selected: <String>{_ruleType},
                  onSelectionChanged: (Set<String> selection) => setState(() => _ruleType = selection.first),
                ),
                const SizedBox(height: 10),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: TextField(
                        controller: _domainController,
                        autocorrect: false,
                        keyboardType: TextInputType.url,
                        textDirection: TextDirection.ltr,
                        decoration: InputDecoration(hintText: context.tr('domainHint'), labelText: context.tr('addDomain')),
                        onSubmitted: (_) => _addRule(),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton.filled(onPressed: _addRule, icon: const Icon(Icons.add_rounded), tooltip: context.tr('add')),
                  ],
                ),
                if (rules.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 10),
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: rules
                          .map(
                            (FilterRule rule) => InputChip(
                              label: Text(rule.domain, textDirection: TextDirection.ltr),
                              onDeleted: () => _guard(() => controller.removeRule(rule.domain)),
                            ),
                          )
                          .toList(),
                    ),
                  ),
                SectionTitle(
                  context.tr('blockedDomainsLog'),
                  trailing: TextButton(
                    onPressed: state.logs.isEmpty ? null : () => _guard(controller.clearLogs),
                    child: Text(context.tr('clearLog')),
                  ),
                ),
                if (state.logs.isEmpty)
                  Text(context.tr('noBlocked'))
                else
                  ...state.logs.take(30).map(
                        (BlockedDomainRecord item) => ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: const Icon(Icons.block_outlined, size: 20),
                          title: Text(item.domain, textDirection: TextDirection.ltr),
                          subtitle: Text(formatDateTime(context, item.blockedAt)),
                          trailing: Text('×${item.hitCount}'),
                        ),
                      ),
                const SizedBox(height: 14),
                Card(
                  elevation: 0,
                  color: Theme.of(context).colorScheme.secondaryContainer.withValues(alpha: 0.4),
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Text(context.tr('testProtectionHint'), style: const TextStyle(height: 1.5)),
                  ),
                ),
                const SizedBox(height: 12),
                OutlinedButton.icon(
                  onPressed: () => Navigator.of(context).push<void>(
                    MaterialPageRoute<void>(builder: (_) => const DnsIntegrityPage()),
                  ),
                  icon: const Icon(Icons.dns_rounded),
                  label: Text(context.tr('dnsIntegrity')),
                ),
              ],
            ),
    );
  }
}
