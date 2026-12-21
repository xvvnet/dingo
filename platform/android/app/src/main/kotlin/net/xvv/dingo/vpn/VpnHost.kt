package net.xvv.dingo.vpn

import android.app.Application
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Process-global bridge the Rust runtime calls (through JNI) inside the :vpn process.
 *
 * Threading rules (see also [Workers]):
 *  - [establish] blocks the calling thread until the VPN service is up and has built the TUN. It
 *    must never run on the main thread, and no lock is held while the caller waits, so the main
 *    thread can always run the service lifecycle.
 *  - [protect] is lock-free on the hot path and safe from any thread.
 *  - [stop] never blocks: teardown is posted to the main thread.
 *
 * The instance of [DingoVpnService] can be replaced at any time (system kill, stop/start races);
 * [generation] orders those races: every [establish] and [stop] bumps it and a deferred teardown
 * only runs when no newer call happened meanwhile.
 */
object VpnHost {
    private const val TAG = "DingoVpnHost"
    private const val SERVICE_START_TIMEOUT_MS = 8_000L

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val main = Handler(Looper.getMainLooper())

    @Volatile private var application: Application? = null

    /** Read lock-free by [protect]; written under [lock]. */
    @Volatile private var service: DingoVpnService? = null

    private var generation = 0L
    private var startFailure: String? = null

    @Volatile private var lastError: String = ""

    /** Elapsed-realtime of the latest establish() call; keeps the idle watchdog off a connect in flight. */
    @Volatile internal var lastEstablishAt: Long = 0L

    @JvmStatic
    fun init(application: Application) {
        this.application = application
    }

    internal fun application(): Application? = application

    /**
     * Starts the foreground VPN service (if needed), builds the TUN interface and returns its
     * detached file descriptor (owned by the caller from now on), or -1 on failure — see
     * [lastError]. A second call re-establishes the interface (used for IPv6 changes); the system
     * tears down the previous interface itself and the caller closes its old descriptor.
     */
    @JvmStatic
    fun establish(ipv6: Boolean): Int {
        val app = application ?: return fail("VpnHost.init was not called")
        if (Looper.myLooper() === Looper.getMainLooper()) {
            return fail("establish() must not run on the main thread")
        }
        lastError = ""
        lastEstablishAt = SystemClock.elapsedRealtime()
        // Twice: a stop() racing with this call may retire the instance between "found it" and
        // "used it"; the second round then starts a fresh one.
        for (round in 0 until 2) {
            val svc = awaitService(app) ?: return -1
            val tun = try {
                svc.establishTun(ipv6)
            } catch (t: Throwable) {
                Log.w(TAG, "establish failed: ${t.javaClass.simpleName}")
                return fail("could not establish the VPN interface (${t.javaClass.simpleName})")
            }
            if (tun == null) {
                if (round == 0 && svc.stopping) continue
                return -1
            }
            lastEstablishAt = SystemClock.elapsedRealtime()
            VpnPrefs.setWantConnected(app, true)
            return try {
                tun.detachFd()
            } catch (t: Throwable) {
                runCatching { tun.close() }
                fail("could not hand over the VPN interface (${t.javaClass.simpleName})")
            }
        }
        return -1
    }

    /** Exempts one socket of the runtime from the VPN, so it reaches the underlying network. */
    @JvmStatic
    fun protect(fd: Int): Boolean = try {
        service?.protect(fd) ?: false
    } catch (_: Throwable) {
        false
    }

    /**
     * Tears the VPN service down (runtime calls this once the tunnel is over). Call it after the
     * TUN descriptor was closed: the system drops the VPN with the descriptor, the service only
     * carries the notification and the system's VPN bookkeeping.
     */
    @JvmStatic
    fun stop() {
        val g = lock.withLock { ++generation }
        application?.let { app ->
            // Not on the main thread: the runtime calls from its workers; a main-thread caller
            // (never expected) is only deferred, not blocked on, by posting.
            if (Looper.myLooper() === Looper.getMainLooper()) {
                Workers.control.execute { VpnPrefs.setWantConnected(app, false) }
            } else {
                VpnPrefs.setWantConnected(app, false)
            }
        }
        main.post { shutdownIfCurrent(g) }
    }

    /** DNS servers of the current underlying (non-VPN) network, comma separated IP literals. */
    @JvmStatic
    fun underlyingDns(): String = service?.underlyingDns()?.joinToString(",") ?: ""

    /** Human-readable reason of the latest failed [establish]; empty when it succeeded. */
    @JvmStatic
    fun lastError(): String = lastError

    // ---- service side -------------------------------------------------------------------------

    internal fun attach(svc: DingoVpnService) {
        lock.withLock {
            service = svc
            startFailure = null
            changed.signalAll()
        }
    }

    /** Forgets `svc` (it is stopping or destroyed); true when it was the current instance. */
    internal fun retire(svc: DingoVpnService): Boolean = lock.withLock {
        if (service === svc) {
            service = null
            true
        } else {
            false
        }
    }

    internal fun startFailed(reason: String) {
        lock.withLock {
            startFailure = reason
            changed.signalAll()
        }
    }

    /** Asks the main thread to tear `svc` down unless a newer establish()/stop() superseded this. */
    internal fun requestShutdown(svc: DingoVpnService, g: Long = currentGeneration()) {
        main.post {
            lock.withLock { if (generation != g || service !== svc) return@post }
            svc.shutdown()
        }
    }

    internal fun generationFor(svc: DingoVpnService): Long? = lock.withLock {
        if (service === svc) generation else null
    }

    @JvmStatic
    fun currentGeneration(): Long = lock.withLock { generation }

    private fun shutdownIfCurrent(g: Long) {
        val svc = lock.withLock {
            if (generation != g) return
            service
        }
        svc?.shutdown()
    }

    private fun awaitService(app: Application): DingoVpnService? {
        val needStart = lock.withLock {
            generation++
            startFailure = null
            service == null
        }
        if (needStart) {
            try {
                ContextCompat.startForegroundService(
                    app,
                    Intent(app, DingoVpnService::class.java).setAction(DingoVpnService.ACTION_START),
                )
            } catch (t: Throwable) {
                // ForegroundServiceStartNotAllowedException (Android 12+), SecurityException, ...
                Log.w(TAG, "cannot start the VPN service: ${t.javaClass.simpleName}")
                fail("cannot start the VPN service (${t.javaClass.simpleName})")
                return null
            }
        }
        var left = TimeUnit.MILLISECONDS.toNanos(SERVICE_START_TIMEOUT_MS)
        return lock.withLock {
            var found: DingoVpnService? = null
            while (found == null) {
                found = service
                if (found != null) break
                val failure = startFailure
                if (failure != null) {
                    fail(failure)
                    break
                }
                if (left <= 0) {
                    fail("the VPN service did not start in time")
                    break
                }
                left = changed.awaitNanos(left)
            }
            found
        }
    }

    internal fun fail(message: String): Int {
        lastError = message
        Log.w(TAG, message)
        return -1
    }
}
