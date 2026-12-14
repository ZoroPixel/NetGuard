import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/models/database_models.dart';
import '../../core/utils/formatters.dart';
import '../../core/widgets/common.dart';
import '../../services/providers.dart';
import '../ports/port_scan_page.dart';

class DeviceDetailPage extends ConsumerStatefulWidget {
  const DeviceDetailPage({super.key, required this.device});
  final DeviceRecord device;

  @override
  ConsumerState<DeviceDetailPage> createState() => _DeviceDetailPageState();
}

class _DeviceDetailPageState extends ConsumerState<DeviceDetailPage> {
  late DeviceRecord _device;
  late final TextEditingController _nameController;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _device = widget.device;
    _nameController = TextEditingController(text: _device.customName ?? '');
    if (_device.isNew) {
      ref.read(appDatabaseProvider).markDeviceSeen(_device.id);
    }
  }

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  Future<void> _saveName() async {
    setState(() => _saving = true);
    final String value = _nameController.text.trim();
    await ref.read(appDatabaseProvider).renameDevice(_device.id, value.isEmpty ? null : value);
    await _reload();
    if (mounted) {
      setState(() => _saving = false);
      showAppSnackBar(context, context.tr('save'));
    }
  }

  Future<void> _setTrusted(bool value) async {
    await ref.read(appDatabaseProvider).setDeviceTrusted(_device.id, value);
    await _reload();
  }

  Future<void> _reload() async {
    final DeviceRecord? fresh = await ref.read(appDatabaseProvider).getDeviceById(_device.id);
    if (fresh != null && mounted) setState(() => _device = fresh);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(_device.displayName)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          Card(
            elevation: 0,
            color: Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.45),
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Row(
                children: <Widget>[
                  CircleAvatar(radius: 28, child: Text(_device.deviceType == 'router' ? 'R' : '?')),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(_device.displayName, style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800)),
                        const SizedBox(height: 4),
                        Text('${_device.ip} • ${context.tr('deviceType.${_device.deviceType}')}'),
                      ],
                    ),
                  ),
                  StatusPill(
                    status: _device.isTrusted ? 'pass' : 'warn',
                    label: context.tr(_device.isTrusted ? 'trusted' : 'untrusted'),
                  ),
                ],
              ),
            ),
          ),
          SectionTitle(context.tr('renameDevice')),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Expanded(
                child: TextField(
                  controller: _nameController,
                  maxLength: 60,
                  decoration: InputDecoration(
                    labelText: context.tr('deviceName'),
                    hintText: context.tr('deviceNameHint'),
                    counterText: '',
                  ),
                ),
              ),
              const SizedBox(width: 10),
              FilledButton(
                onPressed: _saving ? null : _saveName,
                child: Text(context.tr('save')),
              ),
            ],
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            value: _device.isTrusted,
            onChanged: _setTrusted,
            title: Text(context.tr('markTrusted')),
            subtitle: Text(context.tr('trustedExplanation')),
          ),
          const Divider(),
          _InfoRow(label: context.tr('ipAddress'), value: _device.ip),
          _InfoRow(label: context.tr('vendor'), value: _device.vendor),
          _InfoRow(label: context.tr('hostname'), value: _device.hostname ?? context.tr('unknown')),
          _InfoRow(label: context.tr('macAddress'), value: _device.mac ?? context.tr('unknown')),
          if (_device.mac == null)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Text(
                context.tr('noMacReason'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant, height: 1.45),
              ),
            ),
          _InfoRow(label: context.tr('firstSeen'), value: formatDateTime(context, _device.firstSeen)),
          _InfoRow(label: context.tr('lastSeen'), value: formatDateTime(context, _device.lastSeen)),
          SectionTitle(context.tr('openPorts')),
          if (_device.openPorts.isEmpty)
            Text(context.tr('noOpenPorts'))
          else
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: _device.openPorts
                  .map((int port) => Chip(label: Text(port.toString()), avatar: const Icon(Icons.lan_outlined, size: 16)))
                  .toList(),
            ),
          SectionTitle(context.tr('services')),
          if (_device.services.isEmpty)
            Text(context.tr('noResults'))
          else
            ..._device.services.map(
              (service) => ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(service.source == 'ssdp' ? Icons.settings_input_antenna_rounded : Icons.dns_outlined),
                title: Text(service.service ?? service.hostname ?? service.source),
                subtitle: Text('${service.source.toUpperCase()}${service.port != null ? ' • ${service.port}' : ''}'),
              ),
            ),
          const SizedBox(height: 20),
          FilledButton.icon(
            onPressed: () => Navigator.of(context).push<void>(
              MaterialPageRoute<void>(
                builder: (_) => PortScannerPage(initialTarget: _device.ip, deviceName: _device.displayName),
              ),
            ),
            icon: const Icon(Icons.lan_rounded),
            label: Text(context.tr('scanPorts')),
          ),
        ],
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow({required this.label, required this.value});
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(width: 126, child: Text(label, style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant))),
          Expanded(child: SelectableText(value, textDirection: value.contains(RegExp(r'[0-9.:]')) ? TextDirection.ltr : null)),
        ],
      ),
    );
  }
}
