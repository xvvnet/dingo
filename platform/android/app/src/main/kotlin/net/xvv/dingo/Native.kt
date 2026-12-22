package net.xvv.dingo

import android.app.Application

/**
 * Process-wide JNI boundary into the single native library (`libnsh.so`, built from
 * `platform/android/runtime`).
 *
 * `DingoApplication.onCreate` loads `"nsh"` before calling [init]; this object intentionally does
 * not load any library of its own.
 */
object Native {
    /**
     * Initialize the native runtime once per process.
     *
     * - Both processes initialize `rustls-platform-verifier` and app metadata before any HTTPS.
     * - UI process (`vpnProcess = false`) registers NSH UI sets and the UI -> `:vpn` IPC bridge.
     * - `:vpn` process (`vpnProcess = true`) registers Android Keystore, `AndroidHostBridge`, and
     *   the single process-global `OperatorManager`.
     */
    @JvmStatic
    external fun init(application: Application, vpnProcess: Boolean, versionName: String, versionCode: Int)

    /**
     * Dispatch one serialized UTF-8 JSON control-plane request in the `:vpn` process.
     *
     * Must only be called on a blocking worker thread in `:vpn` (never on the main thread).
     */
    @JvmStatic
    external fun request(payload: ByteArray): ByteArray

    /** Run a service poll on the VPN worker without serializing a UI snapshot. */
    @JvmStatic
    external fun refreshService()

    /** Notify the running `:vpn` engine that the active physical default network changed. */
    @JvmStatic
    external fun networkChanged()

    /** Handle Android OS VPN revocation (`VpnService.onRevoke`) inside `:vpn`. */
    @JvmStatic
    external fun revoke(generation: Long)

    /**
     * Return a compact `HostResponse` UTF-8 JSON payload for the foreground VPN notification in
     * `:vpn` (never includes live flow rows or credentials).
     */
    @JvmStatic
    external fun status(): ByteArray
}
