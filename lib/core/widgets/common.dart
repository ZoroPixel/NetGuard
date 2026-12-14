import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import '../l10n/app_localizations.dart';
import '../l10n/finding_copy.dart';
import '../models/network_models.dart';

Color statusColor(BuildContext context, String statusOrSeverity) {
  final ColorScheme colors = Theme.of(context).colorScheme;
  return switch (statusOrSeverity) {
    'pass' => const Color(0xFF16855B),
    'fail' || 'critical' || 'high' => colors.error,
    'warn' || 'medium' => const Color(0xFFD07A12),
    _ => colors.primary,
  };
}

IconData statusIcon(String status) => switch (status) {
      'pass' => Icons.check_circle_rounded,
      'fail' => Icons.error_rounded,
      'warn' => Icons.warning_amber_rounded,
      _ => Icons.info_rounded,
    };

class StatusPill extends StatelessWidget {
  const StatusPill({super.key, required this.status, this.label});

  final String status;
  final String? label;

  @override
  Widget build(BuildContext context) {
    final Color color = statusColor(context, status);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(statusIcon(status), size: 16, color: color),
          const SizedBox(width: 5),
          Flexible(
            child: Text(
              label ?? context.tr(status),
              style: TextStyle(color: color, fontWeight: FontWeight.w700, fontSize: 12),
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
    );
  }
}

class EmptyState extends StatelessWidget {
  const EmptyState({
    super.key,
    required this.icon,
    required this.title,
    required this.body,
    this.action,
  });

  final IconData icon;
  final String title;
  final String body;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: <Widget>[
            Container(
              width: 82,
              height: 82,
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.primaryContainer,
                shape: BoxShape.circle,
              ),
              child: Icon(icon, size: 40, color: Theme.of(context).colorScheme.onPrimaryContainer),
            ),
            const SizedBox(height: 20),
            Text(title, style: Theme.of(context).textTheme.titleLarge, textAlign: TextAlign.center),
            const SizedBox(height: 10),
            Text(
              body,
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                    height: 1.5,
                  ),
              textAlign: TextAlign.center,
            ),
            if (action != null) ...<Widget>[const SizedBox(height: 22), action!],
          ],
        ),
      ),
    );
  }
}

class ListSkeleton extends StatefulWidget {
  const ListSkeleton({super.key, this.itemCount = 4});
  final int itemCount;

  @override
  State<ListSkeleton> createState() => _ListSkeletonState();
}

class _ListSkeletonState extends State<ListSkeleton> with SingleTickerProviderStateMixin {
  late final AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 1100))
      ..repeat(reverse: true);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final Color base = Theme.of(context).colorScheme.surfaceContainerHighest;
    return FadeTransition(
      opacity: Tween<double>(begin: 0.4, end: 0.85).animate(_controller),
      child: ListView.separated(
        padding: const EdgeInsets.all(16),
        itemCount: widget.itemCount,
        separatorBuilder: (_, __) => const SizedBox(height: 12),
        itemBuilder: (BuildContext context, int index) => Container(
          height: index == 0 ? 148 : 92,
          decoration: BoxDecoration(color: base, borderRadius: BorderRadius.circular(18)),
        ),
      ),
    );
  }
}

class FriendlyError extends StatelessWidget {
  const FriendlyError({
    super.key,
    required this.message,
    this.code,
    this.onRetry,
    this.onOpenSettings,
    this.onOpenLocation,
  });

  final String message;
  final String? code;
  final VoidCallback? onRetry;
  final VoidCallback? onOpenSettings;
  final VoidCallback? onOpenLocation;

  @override
  Widget build(BuildContext context) {
    return EmptyState(
      icon: Icons.wifi_off_rounded,
      title: context.errorText(code),
      body: code != null && context.errorText(code) != message ? message : '',
      action: Wrap(
        spacing: 8,
        runSpacing: 8,
        alignment: WrapAlignment.center,
        children: <Widget>[
          if (onRetry != null)
            FilledButton.icon(
              onPressed: onRetry,
              icon: const Icon(Icons.refresh_rounded),
              label: Text(context.tr('retry')),
            ),
          if (onOpenLocation != null)
            OutlinedButton(
              onPressed: onOpenLocation,
              child: Text(context.tr('openLocationSettings')),
            ),
          if (onOpenSettings != null)
            OutlinedButton(
              onPressed: onOpenSettings,
              child: Text(context.tr('openSettings')),
            ),
        ],
      ),
    );
  }
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.title, {super.key, this.trailing});
  final String title;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(4, 18, 4, 10),
      child: Row(
        children: <Widget>[
          Expanded(child: Text(title, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800))),
          if (trailing != null) trailing!,
        ],
      ),
    );
  }
}

class AuditCheckCard extends StatelessWidget {
  const AuditCheckCard({super.key, required this.check});

  final AuditCheckModel check;

  @override
  Widget build(BuildContext context) {
    final FindingText copy = FindingCatalog.forCheck(check.id, context.l10n.isArabic);
    final String? reason = check.details['reason'] as String?;
    final bool inconclusive = check.details['inconclusive'] == true ||
        check.details['checked'] == false ||
        const <String>{'check_unavailable', 'web_unavailable', 'unsupported_login', 'ssid_unavailable', 'inconclusive'}
            .contains(reason);
    final String displayStatus = inconclusive ? 'inconclusive' : check.status;
    final Color color = statusColor(context, displayStatus);
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 10),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      clipBehavior: Clip.antiAlias,
      child: ExpansionTile(
        leading: Icon(statusIcon(displayStatus), color: color),
        title: Text(copy.title, style: const TextStyle(fontWeight: FontWeight.w700)),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Align(
            alignment: AlignmentDirectional.centerStart,
            child: StatusPill(
              status: displayStatus,
              label: '${context.tr(displayStatus)} • ${context.tr(check.severity)}',
            ),
          ),
        ),
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 0, 18, 18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                _ExplanationBlock(title: context.tr('whatItMeans'), body: copy.meaning),
                _ExplanationBlock(title: context.tr('howRisky'), body: copy.risk),
                _ExplanationBlock(title: context.tr('howToFix'), body: copy.fix),
                if (check.details['updateUrl'] is String) ...<Widget>[
                  const SizedBox(height: 8),
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: OutlinedButton.icon(
                      onPressed: () => _openUpdate(check.details['updateUrl'] as String),
                      icon: const Icon(Icons.system_update_alt_rounded),
                      label: Text(context.tr('checkUpdates')),
                    ),
                  ),
                ],
                if (check.details.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(context.tr('evidence'), style: Theme.of(context).textTheme.labelLarge),
                  const SizedBox(height: 6),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Theme.of(context).colorScheme.surfaceContainerHighest.withValues(alpha: 0.5),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Directionality(
                      textDirection: TextDirection.ltr,
                      child: SelectableText(
                        _prettyDetails(check.details),
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(fontFamily: 'monospace', height: 1.4),
                      ),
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

  static String _prettyDetails(Map<String, dynamic> details) {
    try {
      const JsonEncoder encoder = JsonEncoder.withIndent('  ');
      final String encoded = encoder.convert(details);
      return encoded.length > 2400 ? '${encoded.substring(0, 2400)}\n…' : encoded;
    } on JsonUnsupportedObjectError {
      return details.toString();
    }
  }

  static Future<void> _openUpdate(String value) async {
    final Uri? uri = Uri.tryParse(value);
    if (uri != null && uri.scheme == 'https') {
      await launchUrl(uri, mode: LaunchMode.externalApplication);
    }
  }
}

class _ExplanationBlock extends StatelessWidget {
  const _ExplanationBlock({required this.title, required this.body});
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(title, style: TextStyle(fontWeight: FontWeight.w800, color: Theme.of(context).colorScheme.primary)),
          const SizedBox(height: 4),
          Text(body, style: const TextStyle(height: 1.5)),
        ],
      ),
    );
  }
}

void showAppSnackBar(BuildContext context, String message, {bool error = false}) {
  if (!context.mounted) return;
  ScaffoldMessenger.of(context)
    ..hideCurrentSnackBar()
    ..showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: error ? Theme.of(context).colorScheme.errorContainer : null,
      ),
    );
}
