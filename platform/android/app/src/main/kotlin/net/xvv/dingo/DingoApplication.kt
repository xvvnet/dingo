package net.xvv.dingo

import android.app.Application
import net.xvv.dingo.storage.KeystoreStorage
import net.xvv.dingo.update.ApkUpdates
import net.xvv.dingo.vpn.VpnHost

/**
 * Runs in both processes: the UI process (NSH, the native module, the scanner) and `:vpn` (the single
 * OperatorManager, the engine and the VPN service). Each one loads the one native library and tells Rust which
 * it is; Rust never has to guess from the process name.
 */
class DingoApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val vpnProcess = getProcessName().endsWith(VPN_PROCESS_SUFFIX)

        // One cdylib (Cargo's libdingo_android.so) is packaged as libnsh.so, the name NSH's Java runtime loads.
        System.loadLibrary(LIBRARY)
        KeystoreStorage.init(this)

        if (vpnProcess) {
            // The host answers the engine's establish/protect/stop calls, so it exists before the engine can ask.
            VpnHost.init(this)
        } else {
            ApkUpdates.init(this)
        }
        // Each process has its own Rust globals. The :vpn process answers productInfo for Settings.
        Native.init(this, vpnProcess, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE)
    }

    private companion object {
        const val LIBRARY = "nsh"
        const val VPN_PROCESS_SUFFIX = ":vpn"
    }
}
