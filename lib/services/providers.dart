import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../core/db/app_database.dart';
import '../core/models/database_models.dart';
import '../core/models/network_models.dart';
import '../core/settings/settings_controller.dart';
import 'blocklist_service.dart';
import 'cve_service.dart';
import 'notification_service.dart';
import 'oui_service.dart';
import 'permission_service.dart';
import 'platform_service.dart';
import 'report_exporter.dart';

final Provider<SharedPreferences> sharedPreferencesProvider =
    Provider<SharedPreferences>((Ref ref) => throw UnimplementedError('Overridden in main'));

final Provider<AppDatabase> appDatabaseProvider =
    Provider<AppDatabase>((Ref ref) => throw UnimplementedError('Overridden in main'));

final StateNotifierProvider<SettingsController, AppSettings> settingsProvider =
    StateNotifierProvider<SettingsController, AppSettings>(
  (Ref ref) => SettingsController(ref.watch(sharedPreferencesProvider)),
);

final Provider<PlatformService> platformServiceProvider = Provider<PlatformService>((Ref ref) => PlatformService());
final Provider<PermissionCoordinator> permissionCoordinatorProvider =
    Provider<PermissionCoordinator>((Ref ref) => PermissionCoordinator(
          ref.watch(platformServiceProvider),
          resolveNetworkKey: (NetworkDetails network) =>
              ref.read(appDatabaseProvider).resolveNetworkKey(network),
        ));
final Provider<NotificationService> notificationServiceProvider =
    Provider<NotificationService>((Ref ref) => throw UnimplementedError('Overridden in main'));
final Provider<OuiService> ouiServiceProvider = Provider<OuiService>((Ref ref) => OuiService());
final Provider<BlocklistService> blocklistServiceProvider = Provider<BlocklistService>((Ref ref) => BlocklistService());
final Provider<CveService> cveServiceProvider =
    Provider<CveService>((Ref ref) => CveService(ref.watch(appDatabaseProvider)));
final Provider<ReportExporter> reportExporterProvider =
    Provider<ReportExporter>((Ref ref) => ReportExporter(ref.watch(appDatabaseProvider)));

/// Incremented after any local write that should refresh dashboard/history/alerts.
final StateProvider<int> localDataRevisionProvider = StateProvider<int>((Ref ref) => 0);

final StateNotifierProvider<CurrentNetworkController, AsyncValue<NetworkDetails?>> currentNetworkProvider =
    StateNotifierProvider<CurrentNetworkController, AsyncValue<NetworkDetails?>>(
  (Ref ref) => CurrentNetworkController(ref),
);

class CurrentNetworkController extends StateNotifier<AsyncValue<NetworkDetails?>> {
  CurrentNetworkController(this._ref) : super(const AsyncValue<NetworkDetails?>.loading()) {
    refresh();
  }

  final Ref _ref;
  Future<NetworkDetails?>? _activeLoad;

  /// Completes with the first loaded network without starting a duplicate channel request.
  /// Once state contains data, returns that latest value (including after [setNetwork]).
  Future<NetworkDetails?> get ready {
    final AsyncValue<NetworkDetails?> current = state;
    if (current.hasValue) return Future<NetworkDetails?>.value(current.value);
    return _activeLoad ?? Future<NetworkDetails?>.value(null);
  }

  Future<NetworkDetails?> refresh() {
    final Future<NetworkDetails?> load = _load();
    _activeLoad = load;
    return load;
  }

  Future<NetworkDetails?> _load() async {
    try {
      NetworkDetails network = await _ref.read(platformServiceProvider).getCurrentNetwork();
      final String resolvedKey = await _ref.read(appDatabaseProvider).resolveNetworkKey(network);
      if (resolvedKey != network.networkKey) network = network.copyWith(networkKey: resolvedKey);
      state = AsyncValue<NetworkDetails?>.data(network);
      return network;
    } catch (error, stackTrace) {
      state = AsyncValue<NetworkDetails?>.error(error, stackTrace);
      return null;
    }
  }

  void setNetwork(NetworkDetails network) {
    state = AsyncValue<NetworkDetails?>.data(network);
  }
}

class DashboardData {
  const DashboardData({required this.scans, required this.devices, required this.checks});
  final List<ScanRecord> scans;
  final List<DeviceRecord> devices;
  final List<StoredCheck> checks;
}

final FutureProvider<DashboardData> dashboardDataProvider = FutureProvider<DashboardData>((Ref ref) async {
  ref.watch(localDataRevisionProvider);
  ref.watch(currentNetworkProvider);
  final NetworkDetails? network = await ref.read(currentNetworkProvider.notifier).ready;
  if (network == null) {
    return const DashboardData(scans: <ScanRecord>[], devices: <DeviceRecord>[], checks: <StoredCheck>[]);
  }
  final AppDatabase db = ref.watch(appDatabaseProvider);
  final List<dynamic> results = await Future.wait<dynamic>(<Future<dynamic>>[
    db.getScans(networkKey: network.networkKey, limit: 100),
    db.getDevices(network.networkKey),
    db.getLatestChecks(network.networkKey),
  ]);
  return DashboardData(
    scans: results[0] as List<ScanRecord>,
    devices: results[1] as List<DeviceRecord>,
    checks: results[2] as List<StoredCheck>,
  );
});

final FutureProvider<List<ScanRecord>> scanHistoryProvider = FutureProvider<List<ScanRecord>>((Ref ref) async {
  ref.watch(localDataRevisionProvider);
  return ref.watch(appDatabaseProvider).getScans();
});

final FutureProvider<List<BlocklistMeta>> blocklistMetaProvider = FutureProvider<List<BlocklistMeta>>((Ref ref) {
  return ref.watch(appDatabaseProvider).getBlocklistMeta();
});

final FutureProvider<List<AlertRecord>> alertsProvider = FutureProvider<List<AlertRecord>>((Ref ref) async {
  ref.watch(localDataRevisionProvider);
  return ref.watch(appDatabaseProvider).getAlerts(limit: 60);
});
