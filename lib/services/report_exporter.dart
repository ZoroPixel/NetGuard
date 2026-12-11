import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:pdf/pdf.dart';
import 'package:pdf/widgets.dart' as pw;
import 'package:printing/printing.dart';
import 'package:share_plus/share_plus.dart';

import '../core/db/app_database.dart';
import '../core/l10n/finding_copy.dart';
import '../core/models/database_models.dart';

class ReportExporter {
  ReportExporter(this._database);
  final AppDatabase _database;

  Future<Map<String, dynamic>> buildJson(String scanId) async {
    final ScanDetailsBundle bundle = await _database.getScanDetails(scanId);
    return <String, dynamic>{
      'format': 'netguard-report-v1',
      'exportedAt': DateTime.now().toIso8601String(),
      'privacy': 'User-exported local report. No default-credential passwords are ever stored.',
      'scan': bundle.scan.toJson(),
      'devices': bundle.devices.map((DeviceSnapshot item) => item.toJson()).toList(),
      'ports': bundle.ports.map((StoredPortResult item) => item.toJson()).toList(),
      'checks': bundle.checks.map((StoredCheck item) {
        final FindingText ar = FindingCatalog.forCheck(item.checkId, true);
        final FindingText en = FindingCatalog.forCheck(item.checkId, false);
        return <String, dynamic>{
          ...item.toJson(),
          'guidance': <String, dynamic>{
            'ar': <String, String>{'title': ar.title, 'meaning': ar.meaning, 'risk': ar.risk, 'fix': ar.fix},
            'en': <String, String>{'title': en.title, 'meaning': en.meaning, 'risk': en.risk, 'fix': en.fix},
          },
        };
      }).toList(),
    };
  }

  Future<void> shareJson(String scanId) async {
    final Map<String, dynamic> report = await buildJson(scanId);
    final Directory directory = await getTemporaryDirectory();
    final File file = File(p.join(directory.path, 'netguard-$scanId.json'));
    await file.writeAsString(const JsonEncoder.withIndent('  ').convert(report), flush: true);
    await Share.shareXFiles(
      <XFile>[XFile(file.path, mimeType: 'application/json')],
      subject: 'NetGuard report $scanId',
    );
  }

  Future<void> sharePdf(String scanId) async {
    final ScanDetailsBundle bundle = await _database.getScanDetails(scanId);
    final pw.Document document = pw.Document(
      title: 'NetGuard security report',
      author: 'NetGuard (generated locally)',
      subject: 'User-initiated local network audit export',
    );
    final DateTime timestamp = DateTime.fromMillisecondsSinceEpoch(bundle.scan.scannedAt).toLocal();
    document.addPage(
      pw.MultiPage(
        maxPages: 60,
        pageFormat: PdfPageFormat.a4,
        margin: const pw.EdgeInsets.all(36),
        header: (pw.Context context) => pw.Padding(
          padding: const pw.EdgeInsets.only(bottom: 12),
          child: pw.Row(
            mainAxisAlignment: pw.MainAxisAlignment.spaceBetween,
            children: <pw.Widget>[
              pw.Text('NetGuard', style: pw.TextStyle(fontSize: 20, fontWeight: pw.FontWeight.bold)),
              pw.Text(_ascii(bundle.scan.scanType.toUpperCase())),
            ],
          ),
        ),
        footer: (pw.Context context) => pw.Align(
          alignment: pw.Alignment.centerRight,
          child: pw.Text('Page ${context.pageNumber} / ${context.pagesCount}', style: const pw.TextStyle(fontSize: 9)),
        ),
        build: (pw.Context context) => <pw.Widget>[
          pw.Text('Local network security report', style: pw.TextStyle(fontSize: 18, fontWeight: pw.FontWeight.bold)),
          pw.SizedBox(height: 10),
          _keyValue('Scan ID', bundle.scan.id),
          _keyValue('Timestamp', timestamp.toIso8601String()),
          _keyValue('Network', bundle.scan.networkName),
          _keyValue('Target', bundle.scan.target ?? 'Connected private subnet'),
          _keyValue('Devices found', bundle.scan.deviceCount.toString()),
          pw.SizedBox(height: 16),
          if (bundle.checks.isNotEmpty) ...<pw.Widget>[
            pw.Text('Audit findings', style: pw.TextStyle(fontSize: 15, fontWeight: pw.FontWeight.bold)),
            pw.SizedBox(height: 8),
            ...bundle.checks.map((StoredCheck check) {
              final FindingText copy = FindingCatalog.forCheck(check.checkId, false);
              return pw.Container(
                margin: const pw.EdgeInsets.only(bottom: 10),
                padding: const pw.EdgeInsets.all(10),
                decoration: pw.BoxDecoration(
                  border: pw.Border.all(color: PdfColors.grey400),
                  borderRadius: const pw.BorderRadius.all(pw.Radius.circular(5)),
                ),
                child: pw.Column(
                  crossAxisAlignment: pw.CrossAxisAlignment.start,
                  children: <pw.Widget>[
                    pw.Text('${_ascii(copy.title)} [${check.status.toUpperCase()} / ${check.severity.toUpperCase()}]',
                        style: pw.TextStyle(fontWeight: pw.FontWeight.bold)),
                    pw.SizedBox(height: 4),
                    pw.Text(_ascii(copy.meaning), style: const pw.TextStyle(fontSize: 9)),
                    pw.SizedBox(height: 3),
                    pw.Text('Risk: ${_ascii(copy.risk)}', style: const pw.TextStyle(fontSize: 9)),
                    pw.SizedBox(height: 3),
                    pw.Text('Fix: ${_ascii(copy.fix)}', style: const pw.TextStyle(fontSize: 9)),
                  ],
                ),
              );
            }),
          ],
          if (bundle.devices.isNotEmpty) ...<pw.Widget>[
            pw.SizedBox(height: 10),
            pw.Text('Device snapshot', style: pw.TextStyle(fontSize: 15, fontWeight: pw.FontWeight.bold)),
            pw.SizedBox(height: 8),
            pw.Table(
              border: pw.TableBorder.all(color: PdfColors.grey400, width: 0.5),
              children: <pw.TableRow>[
                _row(<String>['IP', 'Host', 'Vendor', 'Type', 'Open ports'], header: true),
                ...bundle.devices.map((DeviceSnapshot device) => _row(<String>[
                      device.ip,
                      device.hostname ?? '—',
                      device.vendor,
                      device.deviceType,
                      device.openPorts.join(', '),
                    ])),
              ],
            ),
          ],
          if (bundle.ports.isNotEmpty) ...<pw.Widget>[
            pw.SizedBox(height: 16),
            pw.Text('Open TCP ports', style: pw.TextStyle(fontSize: 15, fontWeight: pw.FontWeight.bold)),
            pw.SizedBox(height: 8),
            pw.Table(
              border: pw.TableBorder.all(color: PdfColors.grey400, width: 0.5),
              children: <pw.TableRow>[
                _row(<String>['IP', 'Port', 'Service', 'Risk', 'Product / version'], header: true),
                ...bundle.ports.map((StoredPortResult port) => _row(<String>[
                      port.ip,
                      port.port.toString(),
                      port.service,
                      port.risk,
                      '${port.product ?? ''} ${port.version ?? ''}'.trim(),
                    ])),
              ],
            ),
          ],
          pw.SizedBox(height: 18),
          pw.Text(
            'This PDF uses portable English labels. Export JSON for complete UTF-8 content and bilingual Arabic/English guidance.',
            style: const pw.TextStyle(fontSize: 8, color: PdfColors.grey700),
          ),
        ],
      ),
    );
    await Printing.sharePdf(bytes: await document.save(), filename: 'netguard-$scanId.pdf');
  }

  static pw.Widget _keyValue(String key, String value) => pw.Padding(
        padding: const pw.EdgeInsets.symmetric(vertical: 2),
        child: pw.Row(
          crossAxisAlignment: pw.CrossAxisAlignment.start,
          children: <pw.Widget>[
            pw.SizedBox(width: 105, child: pw.Text('$key:', style: pw.TextStyle(fontWeight: pw.FontWeight.bold))),
            pw.Expanded(child: pw.Text(_ascii(value))),
          ],
        ),
      );

  static pw.TableRow _row(List<String> cells, {bool header = false}) => pw.TableRow(
        decoration: header ? const pw.BoxDecoration(color: PdfColors.grey200) : null,
        children: cells
            .map((String cell) => pw.Padding(
                  padding: const pw.EdgeInsets.all(5),
                  child: pw.Text(
                    _ascii(cell),
                    style: pw.TextStyle(fontSize: 8, fontWeight: header ? pw.FontWeight.bold : pw.FontWeight.normal),
                  ),
                ))
            .toList(),
      );

  static String _ascii(String value) {
    final String portable = String.fromCharCodes(
      value.runes.map((int rune) => rune >= 32 && rune <= 255 ? rune : 63),
    );
    return portable.length <= 1200 ? portable : portable.substring(0, 1200);
  }
}
