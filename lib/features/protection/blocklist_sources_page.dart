import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/db/app_database.dart';
import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/blocklist_service.dart';
import '../../services/platform_service.dart';
import '../../services/providers.dart';
import 'protection_controller.dart';

class BlocklistSourcesPage extends ConsumerStatefulWidget {
  const BlocklistSourcesPage({super.key});

  @override
  ConsumerState<BlocklistSourcesPage> createState() => _BlocklistSourcesPageState();
}

class _BlocklistSourcesPageState extends ConsumerState<BlocklistSourcesPage> {
  bool _busy = false;
  final Set<String> _updating = <String>{};

  Future<void> _guard(Future<void> Function() action) async {
    try {
      await action();
    } catch (error) {
      if (!mounted) return;
      final AppPlatformError details = describePlatformError(error);
      showAppSnackBar(context, context.errorText(details.code), error: true);
    }
  }

  Future<void> _updateOne(BlocklistSourceSetting source, {bool quiet = false}) async {
    if (_updating.contains(source.url)) return;
    setState(() => _updating.add(source.url));
    final AppDatabase db = ref.read(appDatabaseProvider);
    try {
      final int count = await ref.read(blocklistServiceProvider).updateSource(source, db);
      if (ref.read(protectionControllerProvider).running) {
        await ref.read(protectionControllerProvider.notifier).syncConfig();
      }
      if (mounted && !quiet) {
        showAppSnackBar(context, context.tr('sourceUpdated', <String, Object?>{'count': count}));
      }
    } on BlocklistException catch (error) {
      final List<BlocklistMeta> existing = await db.getBlocklistMeta();
      final BlocklistMeta? meta = existing.where((BlocklistMeta item) => item.url == source.url).firstOrNull;
      await db.setBlocklistMeta(
        url: source.url,
        enabled: source.enabled,
        updatedAt: meta?.updatedAt ?? 0,
        domainCount: meta?.domainCount ?? 0,
        error: error.messageKey,
      );
      if (mounted) showAppSnackBar(context, context.tr(error.messageKey), error: true);
    } catch (error) {
      if (mounted) {
        final AppPlatformError details = describePlatformError(error);
        showAppSnackBar(context, context.errorText(details.code), error: true);
      }
    } finally {
      ref.invalidate(blocklistMetaProvider);
      if (mounted) setState(() => _updating.remove(source.url));
    }
  }

  Future<void> _updateAll() async {
    setState(() => _busy = true);
    try {
      for (final BlocklistSourceSetting source in ref.read(settingsProvider).blocklistSources) {
        if (source.enabled) await _updateOne(source, quiet: true);
      }
      if (mounted) showAppSnackBar(context, context.tr('done'));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _toggle(BlocklistSourceSetting source, bool enabled) => _guard(() => _toggleInternal(source, enabled));

  Future<void> _toggleInternal(BlocklistSourceSetting source, bool enabled) async {
    final BlocklistSourceSetting updated = source.copyWith(enabled: enabled);
    final List<BlocklistSourceSetting> sources = ref.read(settingsProvider).blocklistSources
        .map((BlocklistSourceSetting item) => item.url == source.url ? updated : item)
        .toList();
    await ref.read(settingsProvider.notifier).setBlocklistSources(sources);
    final AppDatabase db = ref.read(appDatabaseProvider);
    final BlocklistMeta? meta = (await db.getBlocklistMeta()).where((BlocklistMeta item) => item.url == source.url).firstOrNull;
    await db.setBlocklistMeta(
      url: source.url,
      enabled: enabled,
      updatedAt: meta?.updatedAt ?? 0,
      domainCount: meta?.domainCount ?? 0,
    );
    if (enabled && (meta?.domainCount ?? 0) == 0) {
      await _updateOne(updated);
    } else if (ref.read(protectionControllerProvider).running) {
      await ref.read(protectionControllerProvider.notifier).syncConfig();
    }
    ref.invalidate(blocklistMetaProvider);
  }

  Future<void> _editUrl({BlocklistSourceSetting? existing}) async {
    final TextEditingController controller = TextEditingController(text: existing?.url ?? 'https://');
    final String? value = await showDialog<String>(
      context: context,
      builder: (BuildContext dialogContext) => AlertDialog(
        title: Text(dialogContext.tr(existing == null ? 'addSource' : 'edit')),
        content: TextField(
          controller: controller,
          autofocus: true,
          keyboardType: TextInputType.url,
          autocorrect: false,
          maxLines: 2,
          textDirection: TextDirection.ltr,
          decoration: InputDecoration(labelText: dialogContext.tr('sourceUrl')),
        ),
        actions: <Widget>[
          TextButton(onPressed: () => Navigator.pop(dialogContext), child: Text(dialogContext.tr('cancel'))),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, controller.text.trim()),
            child: Text(dialogContext.tr('save')),
          ),
        ],
      ),
    );
    controller.dispose();
    if (value == null || value.isEmpty || !mounted) return;
    final Uri? uri = Uri.tryParse(value);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        value.length < 12 ||
        value.length > 2048) {
      showAppSnackBar(context, context.tr('error.invalid_list_url'), error: true);
      return;
    }
    final List<BlocklistSourceSetting> current = List<BlocklistSourceSetting>.of(ref.read(settingsProvider).blocklistSources);
    if (current.any((BlocklistSourceSetting item) => item.url == value && item.url != existing?.url)) {
      showAppSnackBar(context, context.tr('error.invalid_list_url'), error: true);
      return;
    }
    await _guard(() async {
      if (existing != null) {
        await ref.read(appDatabaseProvider).removeBlocklistSource(existing.url);
        final int index = current.indexWhere((BlocklistSourceSetting item) => item.url == existing.url);
        if (index >= 0) current[index] = BlocklistSourceSetting(url: value, enabled: false);
      } else {
        current.add(BlocklistSourceSetting(url: value, enabled: false));
      }
      await ref.read(settingsProvider.notifier).setBlocklistSources(current);
      if (ref.read(protectionControllerProvider).running) {
        await ref.read(protectionControllerProvider.notifier).syncConfig();
      }
      ref.invalidate(blocklistMetaProvider);
    });
  }

  Future<void> _removeSource(BlocklistSourceSetting source) => _guard(() async {
        await ref.read(appDatabaseProvider).removeBlocklistSource(source.url);
        await ref.read(settingsProvider.notifier).setBlocklistSources(
              ref
                  .read(settingsProvider)
                  .blocklistSources
                  .where((BlocklistSourceSetting item) => item.url != source.url)
                  .toList(),
            );
        if (ref.read(protectionControllerProvider).running) {
          await ref.read(protectionControllerProvider.notifier).syncConfig();
        }
        ref.invalidate(blocklistMetaProvider);
      });

  @override
  Widget build(BuildContext context) {
    final List<BlocklistSourceSetting> sources = ref.watch(settingsProvider).blocklistSources;
    final AsyncValue<List<BlocklistMeta>> metadataState = ref.watch(blocklistMetaProvider);
    return Scaffold(
      appBar: AppBar(title: Text(context.tr('blocklistSources'))),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _editUrl(),
        icon: const Icon(Icons.add_link_rounded),
        label: Text(context.tr('addSource')),
      ),
      body: metadataState.when(
        loading: () => const ListSkeleton(),
        error: (_, __) => FriendlyError(
          message: context.tr('errorGeneric'),
          onRetry: () => ref.invalidate(blocklistMetaProvider),
        ),
        data: (List<BlocklistMeta> metadataList) {
          final Map<String, BlocklistMeta> metadata = <String, BlocklistMeta>{
            for (final BlocklistMeta item in metadataList) item.url: item,
          };
          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 96),
            children: <Widget>[
              Card(
                elevation: 0,
                color: Theme.of(context).colorScheme.secondaryContainer.withValues(alpha: 0.4),
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Text(context.tr('remoteListNotice'), style: const TextStyle(height: 1.5)),
                ),
              ),
              Card(
                elevation: 0,
                child: ListTile(
                  leading: const Icon(Icons.offline_bolt_outlined),
                  title: Text(context.tr('starterList')),
                  subtitle: Text(context.tr('starterListNote')),
                  trailing: StatusPill(status: 'pass', label: context.tr('enabled')),
                ),
              ),
              if (sources.any((BlocklistSourceSetting source) => source.enabled))
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 10),
                  child: FilledButton.icon(
                    onPressed: _busy ? null : _updateAll,
                    icon: _busy
                        ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.sync_rounded),
                    label: Text(context.tr('updateLists')),
                  ),
                ),
              ...sources.map((BlocklistSourceSetting source) {
                final BlocklistMeta? meta = metadata[source.url];
                final bool updating = _updating.contains(source.url);
                return Card(
                  elevation: 0,
                  margin: const EdgeInsets.only(bottom: 10),
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Row(
                          children: <Widget>[
                            Expanded(
                              child: SelectableText(
                                source.url,
                                textDirection: TextDirection.ltr,
                                maxLines: 2,
                                style: const TextStyle(fontWeight: FontWeight.w600),
                              ),
                            ),
                            Switch(value: source.enabled, onChanged: (bool value) => _toggle(source, value)),
                          ],
                        ),
                        if (updating) const LinearProgressIndicator(minHeight: 3),
                        const SizedBox(height: 6),
                        Text(
                          '${context.tr('domainCount', <String, Object?>{'count': meta?.domainCount ?? 0})}'
                          '${(meta?.updatedAt ?? 0) > 0 ? ' • ${context.tr('lastUpdated')}: ${formatDateTime(context, meta!.updatedAt)}' : ''}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                        if (meta?.lastError != null)
                          Text(context.tr(meta!.lastError!), style: TextStyle(color: Theme.of(context).colorScheme.error, fontSize: 12)),
                        OverflowBar(
                          alignment: MainAxisAlignment.end,
                          children: <Widget>[
                            TextButton.icon(
                              onPressed: updating ? null : () => _updateOne(source),
                              icon: const Icon(Icons.download_rounded),
                              label: Text(context.tr('updateNow')),
                            ),
                            IconButton(
                              tooltip: context.tr('edit'),
                              onPressed: () => _editUrl(existing: source),
                              icon: const Icon(Icons.edit_outlined),
                            ),
                            IconButton(
                              tooltip: context.tr('remove'),
                              onPressed: () => _removeSource(source),
                              icon: const Icon(Icons.delete_outline_rounded),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                );
              }),
            ],
          );
        },
      ),
    );
  }
}
