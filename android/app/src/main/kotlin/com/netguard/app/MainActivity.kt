package com.netguard.app

import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val wifiPlugin = WifiInfoPlugin()
        flutterEngine.plugins.add(ScannerPlugin(cancelPeerAudits = wifiPlugin::cancelAllAudits))
        flutterEngine.plugins.add(wifiPlugin)
        flutterEngine.plugins.add(ProtectionPlugin())
    }
}
