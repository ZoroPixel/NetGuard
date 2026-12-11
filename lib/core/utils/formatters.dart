import 'package:intl/intl.dart';

import '../l10n/app_localizations.dart';
import 'package:flutter/widgets.dart';

String formatDateTime(BuildContext context, int milliseconds) {
  final DateTime date = DateTime.fromMillisecondsSinceEpoch(milliseconds).toLocal();
  return DateFormat.yMMMd(context.l10n.locale.languageCode).add_jm().format(date);
}

String signalLabel(BuildContext context, int rssi) {
  if (rssi >= -55) return context.tr('signalExcellent');
  if (rssi >= -67) return context.tr('signalGood');
  if (rssi >= -75) return context.tr('signalFair');
  return context.tr('signalWeak');
}

String formatMbps(double? value) => value == null ? '—' : '${value.toStringAsFixed(1)} Mbps';
