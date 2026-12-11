import 'package:flutter/material.dart';
import 'package:permission_handler/permission_handler.dart';

import '../core/l10n/app_localizations.dart';
import '../core/models/network_models.dart';
import '../core/widgets/common.dart';
import '../features/onboarding/permission_rationale_page.dart';
import 'platform_service.dart';

class PermissionCoordinator {
  PermissionCoordinator(this._platform, {this.resolveNetworkKey});
  final PlatformService _platform;
  final Future<String> Function(NetworkDetails network)? resolveNetworkKey;

  Future<NetworkDetails?> prepareScan(BuildContext context) async {
    final bool allowed = await ensureNetworkPermissions(context);
    if (!allowed || !context.mounted) return null;
    try {
      NetworkDetails network = await _platform.preflightScan();
      final String? resolved = await resolveNetworkKey?.call(network);
      if (resolved != null && resolved != network.networkKey) {
        network = network.copyWith(networkKey: resolved);
      }
      return network;
    } catch (error) {
      if (!context.mounted) return null;
      final AppPlatformError details = describePlatformError(error);
      if (details.code == 'LOCATION_OFF') {
        await _showLocationDialog(context);
      } else if (details.code == 'LOCATION_PERMISSION_REQUIRED' || details.code == 'NEARBY_PERMISSION_REQUIRED') {
        // Covers Android's "Approximate location" choice as well as a permission revoked in Settings.
        await _showDenied(context, true);
      } else {
        showAppSnackBar(
          context,
          context.errorText(details.code),
          error: true,
        );
      }
      return null;
    }
  }

  Future<bool> ensureNetworkPermissions(BuildContext context) async {
    final int sdk = await _platform.androidSdk();
    PermissionStatus location = await Permission.locationWhenInUse.status;
    if (!location.isGranted) {
      if (!context.mounted) return false;
      final bool proceed = await PermissionRationalePage.show(context, PermissionTopic.location);
      if (!proceed) return false;
      location = await Permission.locationWhenInUse.request();
      if (!location.isGranted) {
        if (context.mounted) await _showDenied(context, location.isPermanentlyDenied);
        return false;
      }
    }
    if (sdk >= 33) {
      PermissionStatus nearby = await Permission.nearbyWifiDevices.status;
      if (!nearby.isGranted) {
        if (!context.mounted) return false;
        final bool proceed = await PermissionRationalePage.show(context, PermissionTopic.nearbyWifi);
        if (!proceed) return false;
        nearby = await Permission.nearbyWifiDevices.request();
        if (!nearby.isGranted) {
          if (context.mounted) await _showDenied(context, nearby.isPermanentlyDenied);
          return false;
        }
      }
    }
    return true;
  }

  Future<bool> ensureNotifications(BuildContext context) async {
    final int sdk = await _platform.androidSdk();
    if (sdk < 33) return true;
    PermissionStatus status = await Permission.notification.status;
    if (status.isGranted) return true;
    if (!context.mounted) return false;
    final bool proceed = await PermissionRationalePage.show(context, PermissionTopic.notifications);
    if (!proceed) return false;
    status = await Permission.notification.request();
    if (!status.isGranted) {
      if (context.mounted) await _showDenied(context, status.isPermanentlyDenied);
      return false;
    }
    return true;
  }

  Future<void> _showDenied(BuildContext context, bool permanent) async {
    await showDialog<void>(
      context: context,
      builder: (BuildContext dialogContext) => AlertDialog(
        title: Text(dialogContext.tr('permissionTitle')),
        content: Text(dialogContext.tr('permissionDenied')),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(dialogContext.tr('close')),
          ),
          if (permanent)
            FilledButton(
              onPressed: () {
                Navigator.pop(dialogContext);
                openAppSettings();
              },
              child: Text(dialogContext.tr('openSettings')),
            ),
        ],
      ),
    );
  }

  Future<void> _showLocationDialog(BuildContext context) async {
    await showDialog<void>(
      context: context,
      builder: (BuildContext dialogContext) => AlertDialog(
        icon: const Icon(Icons.location_off_outlined),
        title: Text(dialogContext.tr('locationOff')),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(dialogContext.tr('cancel')),
          ),
          FilledButton(
            onPressed: () {
              Navigator.pop(dialogContext);
              _platform.openLocationSettings();
            },
            child: Text(dialogContext.tr('openLocationSettings')),
          ),
        ],
      ),
    );
  }
}
