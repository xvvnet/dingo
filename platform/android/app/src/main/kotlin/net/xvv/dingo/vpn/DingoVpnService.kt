package net.xvv.dingo.vpn

import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Network
import android.net.VpnService
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.app.ServiceCompat
import net.xvv.dingo.Native
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The system VPN service. It owns nothing but the platform side of the tunnel: the foreground
 * notification, the TUN interface (built on request of [VpnHost.establish]) and the lifecycle
 * hooks the system drives (Always-on start, revocation). All policy lives in the Rust runtime.
 *
 * Main-thread rules: nothing here calls Native.* on the main thread. Every entry point that needs
 * the runtime hands the work to [Workers]. startForeground() runs first thing in onCreate() and
 * again on every start command, so a startForegroundService() can never miss its deadline.
 */
class DingoVpnService : VpnService() {
    companion object {
        const val ACTION_START = "net.xvv.dingo.vpn.START"
        const val ACTION_DISCONNECT = "net.xvv.dingo.vpn.DISCONNECT"
        const val NOTIFICATION_ID = 0x4449

        private const val TAG = "DingoVpnService"

        // Fixed in-tunnel addressing, identical to the desktop engines (198.18.0.0/30, fd6d:6577::/126).
        private const val TUN_V4 = "198.18.0.1"
        private const val TUN_V4_PREFIX = 30
        private const val TUN_DNS_V4 = "198.18.0.2"
        private const val TUN_V6 = "fd6d:6577::1"
        private const val TUN_V6_PREFIX = 126
        private const val TUN_DNS_V6 = "fd6d:6577::2"
        private const val TUN_MTU = 1400

        private const val STATUS_PERIOD_S = 5L
        private const val IDLE_AFTER_MS = 20_000L
        private const val RECENT_ESTABLISH_MS = 30_000L
        private const val REVOKE_WATCHDOG_MS = 15_000L
    }

    private val main = Handler(Looper.getMainLooper())

    @Volatile private var shuttingDown = false

    /** True once teardown began; a racing VpnHost.establish() then retries on a fresh instance. */
    internal val stopping: Boolean get() = shuttingDown
    private var network: UnderlyingNetwork? = null
    private var poller: ScheduledFuture<*>? = null
    private val systemConnecting = AtomicBoolean(false)
    private val notifyLock = Any()

    @Volatile private var shownKey: String = ""
    @Volatile private var lastStatus: WireStatus? = null
    private var idleSince = 0L

    // ---- lifecycle ----------------------------------------------------------------------------

    override fun onCreate() {
        super.onCreate()
        // First thing: the 5-10 s deadline of startForegroundService() must not depend on
        // anything below (and never on Native, which may block).
        VpnNotification.ensureChannel(this)
        if (!enterForeground(VpnNotification.build(this, null))) {
            VpnHost.startFailed("the VPN service could not enter the foreground")
            shuttingDown = true
            stopSelf()
            return
        }
        VpnHost.attach(this)
        ensurePoller()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // A stop that raced with this start may have run already: this start wins.
        synchronized(notifyLock) { shuttingDown = false }
        if (!enterForeground(VpnNotification.build(this, lastStatus))) {
            VpnHost.startFailed("the VPN service could not enter the foreground")
            shutdown()
            return START_NOT_STICKY
        }
        VpnHost.attach(this)
        ensurePoller()
        when {
            intent == null -> recoverAfterProcessDeath()
            intent.action == ACTION_DISCONNECT -> disconnectFromNotification()
            intent.action == VpnService.SERVICE_INTERFACE -> startFromSystem()
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent?.action == VpnService.SERVICE_INTERFACE) {
            // The system (Always-on VPN / lockdown) binds instead of or besides starting us.
            VpnHost.attach(this)
            startFromSystem()
            return super.onBind(intent)
        }
        return null
    }

    /** The user (or another VPN app) revoked our permission; the system has already dropped the interface. */
    override fun onRevoke() {
        // Main thread: Native.revoke() blocks on engine teardown, so it runs on its own worker.
        val generation = VpnHost.generationFor(this) ?: return
        main.postDelayed({ VpnHost.requestShutdown(this, generation) }, REVOKE_WATCHDOG_MS)
        Workers.revoke.execute {
            try {
                VpnPrefs.revoke(generation, VpnHost::currentGeneration, Native::revoke) {
                    VpnPrefs.setWantConnected(application, false)
                }
            } catch (t: Throwable) {
                Log.w(TAG, "revoke failed: ${t.javaClass.simpleName}")
            } finally {
                VpnHost.requestShutdown(this, generation)
            }
        }
    }

    override fun onDestroy() {
        synchronized(notifyLock) { shuttingDown = true }
        VpnHost.retire(this)
        cancelPoller()
        stopNetwork()
        main.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    /** Leaves the foreground and stops the service. The tunnel itself belongs to the runtime. */
    internal fun shutdown() {
        if (Looper.myLooper() !== Looper.getMainLooper()) {
            main.post(::shutdown)
            return
        }
        synchronized(notifyLock) {
            if (shuttingDown) return
            shuttingDown = true
        }
        VpnHost.retire(this)
        cancelPoller()
        stopNetwork()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        stopSelf()
    }

    @Synchronized
    private fun cancelPoller() {
        poller?.cancel(false)
        poller = null
    }

    @Synchronized
    private fun ensurePoller() {
        if (poller == null) {
            poller = Workers.status.scheduleWithFixedDelay(::pollOnce, 1, STATUS_PERIOD_S, TimeUnit.SECONDS)
        }
    }

    // ---- TUN ----------------------------------------------------------------------------------

    /**
     * Builds (or replaces) the TUN interface. Runs on the runtime's worker thread. IPv6 is always
     * routed into the tunnel — also when `ipv6` is false — so that nothing can bypass it over a
     * dual-stack network; the engine drops IPv6 itself while the feature is off.
     */
    internal fun establishTun(ipv6: Boolean): ParcelFileDescriptor? {
        if (shuttingDown) {
            VpnHost.fail("the VPN service is shutting down")
            return null
        }
        if (VpnService.prepare(this) != null) {
            VpnHost.fail("the VPN permission is not granted")
            return null
        }
        val monitor = ensureNetwork()
        val underlying = monitor.best()
        val builder = Builder()
            .setSession("Dingo")
            .setMtu(TUN_MTU)
            .setMetered(false)
            .addAddress(TUN_V4, TUN_V4_PREFIX)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(TUN_DNS_V4)
            .addAddress(TUN_V6, TUN_V6_PREFIX)
            .addRoute("::", 0)
        if (ipv6) builder.addDnsServer(TUN_DNS_V6)
        // The control plane and the engine's own sockets must never loop through the tunnel.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            VpnHost.fail("cannot exclude Dingo from its own VPN (${e.javaClass.simpleName})")
            return null
        }
        if (underlying != null) builder.setUnderlyingNetworks(arrayOf(underlying))
        packageManager.getLaunchIntentForPackage(packageName)?.let {
            builder.setConfigureIntent(
                android.app.PendingIntent.getActivity(
                    this, 0, it,
                    android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        }
        val tun = try {
            builder.establish()
        } catch (e: Exception) {
            VpnHost.fail("the system refused the VPN interface (${e.javaClass.simpleName})")
            return null
        }
        if (tun == null) {
            VpnHost.fail("the VPN permission was revoked")
            return null
        }
        monitor.start()
        return tun
    }

    internal fun underlyingDns(): List<String> = network?.dns() ?: emptyList()

    @Synchronized
    private fun ensureNetwork(): UnderlyingNetwork =
        network ?: UnderlyingNetwork(this) { nets: Array<Network>? -> setUnderlyingNetworks(nets) }.also { network = it }

    @Synchronized
    private fun stopNetwork() {
        network?.stop()
        network = null
    }

    // ---- system / notification driven starts -------------------------------------------------

    /** Always-on VPN or boot-time start: connect through the same action JSON as every other entry. */
    private fun startFromSystem() {
        connectAsync(requireWant = false)
    }

    /** Null intent = the system restarted us after the process died. Restore the tunnel if it was up. */
    private fun recoverAfterProcessDeath() {
        connectAsync(requireWant = true)
    }

    private fun connectAsync(requireWant: Boolean) {
        if (!systemConnecting.compareAndSet(false, true)) return
        try {
            Workers.control.execute {
                try {
                    val app = application
                    if (requireWant && (!VpnPrefs.wantConnected(app) || !VpnPrefs.allowStickyRestart(app))) {
                        VpnHost.requestShutdown(this)
                        return@execute
                    }
                    val status = readStatus()
                    if (status?.active == true) return@execute
                    Native.request(Wire.CONNECT)
                    settleAfterRequest()
                } catch (t: Throwable) {
                    Log.w(TAG, "system connect failed: ${t.javaClass.simpleName}")
                    VpnHost.requestShutdown(this)
                } finally {
                    systemConnecting.set(false)
                }
            }
        } catch (t: Throwable) {
            systemConnecting.set(false)
        }
    }

    private fun disconnectFromNotification() {
        try {
            Workers.control.execute {
                try {
                    Native.request(Wire.DISCONNECT)
                    settleAfterRequest()
                } catch (t: Throwable) {
                    Log.w(TAG, "disconnect failed: ${t.javaClass.simpleName}")
                    VpnHost.requestShutdown(this)
                }
            }
        } catch (t: Throwable) {
            VpnHost.requestShutdown(this)
        }
    }

    /** After a connect/disconnect we started ourselves: end the service when nothing is running. */
    private fun settleAfterRequest() {
        val status = readStatus()
        if (status == null || status.idle) VpnHost.requestShutdown(this)
    }

    // ---- status / notification ---------------------------------------------------------------

    private fun readStatus(): WireStatus? = try {
        Wire.parse(Native.status())
    } catch (t: Throwable) {
        null
    }

    private fun pollOnce() {
        if (shuttingDown) return
        try {
            val status = readStatus()
            lastStatus = status
            val key = VpnNotification.key(status)
            if (key != shownKey) {
                val notification = VpnNotification.build(this, status)
                synchronized(notifyLock) {
                    if (shuttingDown) return
                    shownKey = key
                    getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification)
                }
            }
            watchIdle(status)
            // The Activity can be detached and /v1/events can be offline. Use the same
            // serialized controller as foreground polls, which drains each sample once.
            if (status?.active == true && !shuttingDown) Native.refreshService()
        } catch (t: Throwable) {
            Log.w(TAG, "status refresh failed: ${t.javaClass.simpleName}")
        }
    }

    /**
     * A started service with no tunnel behind it (failed connect nobody tidied up, stop races)
     * must not keep a notification forever: end it once the runtime has been idle for a while and
     * no establish is in flight.
     */
    private fun watchIdle(status: WireStatus?) {
        val now = SystemClock.elapsedRealtime()
        val idle = status != null && status.idle
        if (!idle || now - VpnHost.lastEstablishAt < RECENT_ESTABLISH_MS || systemConnecting.get()) {
            idleSince = 0L
            return
        }
        if (idleSince == 0L) idleSince = now
        if (now - idleSince >= IDLE_AFTER_MS) VpnHost.requestShutdown(this)
    }

    // ---- foreground ---------------------------------------------------------------------------

    private fun enterForeground(notification: Notification): Boolean = try {
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, foregroundType())
        true
    } catch (t: Throwable) {
        // ForegroundServiceStartNotAllowedException, InvalidForegroundServiceTypeException,
        // SecurityException (missing FOREGROUND_SERVICE_* permission): cannot run as a VPN service.
        Log.w(TAG, "startForeground failed: ${t.javaClass.simpleName}")
        false
    }

    /** The type(s) the manifest declares for this service (Android 14 insists on an exact match). */
    private fun foregroundType(): Int {
        val declared = try {
            packageManager.getServiceInfo(ComponentName(this, DingoVpnService::class.java), 0).foregroundServiceType
        } catch (_: Exception) {
            0
        }
        return if (declared != 0) declared else ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST
    }
}
