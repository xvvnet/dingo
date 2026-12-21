package net.xvv.dingo.vpn

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import java.io.EOFException
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * UI-process side of the private control channel to the :vpn process.
 *
 *  - [attach]/[detach] bracket the foreground Activity: the control service stays bound while any
 *    UI is active (also while disconnected), and the VPN consent dialog is shown through it.
 *  - [request] is the only call the native module makes: it carries one serialized Request to the
 *    single OperatorManager in :vpn and returns the serialized Response. It blocks, so it must run
 *    on a worker (it refuses to run on the main thread instead of freezing the UI).
 *
 * `connect` first makes sure the VPN permission exists (consent dialog via the attached, started
 * Activity) and only then reaches Native: a refusal never reaches the runtime and comes back as
 * an ordinary error response with `errorKind: "cancelled"`.
 *
 * Binder resilience: the connection survives :vpn process death (the system re-creates the
 * service); requests in flight at that moment fail, and are repeated once only when repeating is
 * harmless (status/disconnect/product-info/discovery). Everything else reports an error rather
 * than risking a duplicated login, connect or server change.
 */
object VpnClient {
    private const val TAG = "DingoVpnClient"
    private const val KEY_VPN = "net.xvv.dingo.vpn.permission"

    private const val BIND_TIMEOUT_MS = 10_000L
    private const val REPLY_TIMEOUT_MS = 180_000L
    private const val TRAFFIC_TIMEOUT_MS = 450L
    private const val PERMISSION_TIMEOUT_MS = 300_000L
    private const val UNBIND_DELAY_MS = 3_000L

    private val IDEMPOTENT = setOf("status", "disconnect", "productInfo", "discoverServer")

    private val main = Handler(Looper.getMainLooper())
    private val lock = java.lang.Object()

    // ---- state guarded by `lock` --------------------------------------------------------------
    private var appContext: Context? = null
    private var ui: Ui? = null
    private val attached = HashMap<ComponentActivity, Ui>()
    private var holders = 0
    private var bound = false
    private var remote: IControlService? = null
    private var remoteBinder: IBinder? = null
    private var remoteDeath: IBinder.DeathRecipient? = null
    private var vpnWait: Wait? = null

    @Volatile private var lastEpoch = 0L

    private val waiters = ConcurrentHashMap<Long, Waiter>()
    private val tickets = AtomicLong()

    private class Ui(
        val activity: ComponentActivity,
        val vpnLauncher: ActivityResultLauncher<Intent>?,
        val observer: DefaultLifecycleObserver,
    ) {
        @Volatile var started = false
    }

    private class Wait {
        val done = CountDownLatch(1)

        @Volatile var ok = false
    }

    private sealed interface Reply {
        class Data(val bytes: ByteArray) : Reply
        class Pipe(val fd: ParcelFileDescriptor, val length: Int) : Reply
        data object Died : Reply
    }

    private class Waiter {
        val done = CountDownLatch(1)

        @Volatile var reply: Reply? = null

        fun complete(r: Reply): Boolean {
            synchronized(this) {
                if (reply != null) return false
                reply = r
            }
            done.countDown()
            return true
        }
    }

    // ---- Activity binding ---------------------------------------------------------------------

    /** Call from Activity.onCreate, before the Activity is STARTED. */
    @JvmStatic
    fun attach(activity: ComponentActivity) {
        if (synchronized(lock) { attached.containsKey(activity) }) return
        val registry = activity.activityResultRegistry
        val vpn = register(KEY_VPN) {
            registry.register(KEY_VPN, activity, ActivityResultContracts.StartActivityForResult()) {
                finishWait(takeVpnWait(), it.resultCode == Activity.RESULT_OK)
            }
        }
        lateinit var holder: Ui
        val observer = object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) {
                holder.started = true
            }

            override fun onStop(owner: LifecycleOwner) {
                holder.started = false
            }
        }
        holder = Ui(activity, vpn, observer)
        synchronized(lock) {
            appContext = activity.applicationContext
            attached[activity] = holder
            ui = holder
        }
        activity.lifecycle.addObserver(observer)
        acquireHolder()
    }

    /** Call from Activity.onDestroy. */
    @JvmStatic
    fun detach(activity: ComponentActivity) {
        // Every attach acquired the binding once, so every attached activity releases it once.
        val mine = synchronized(lock) {
            val removed = attached.remove(activity)
            if (removed != null && ui === removed) ui = attached.values.firstOrNull()
            removed
        } ?: return
        activity.lifecycle.removeObserver(mine.observer)
        // A rotation re-attaches at once (the registry hands the pending result to the new
        // callbacks); anything else ends the wait.
        if (!activity.isChangingConfigurations) cancelWaits()
        releaseHolder()
    }

    /**
     * Identifies the current :vpn process incarnation (0 until the first reply was seen). A change
     * means the process restarted, so anything cached from the previous incarnation is stale.
     */
    @JvmStatic
    fun processEpoch(): Long {
        val svc = synchronized(lock) { remote }
        if (svc != null && Looper.myLooper() !== Looper.getMainLooper()) {
            try {
                lastEpoch = svc.epoch()
            } catch (_: RemoteException) {
            }
        }
        return lastEpoch
    }

    private fun <I> register(key: String, block: () -> ActivityResultLauncher<I>): ActivityResultLauncher<I>? = try {
        block()
    } catch (e: IllegalStateException) {
        Log.w(TAG, "$key launcher unavailable: attach() must run before STARTED")
        null
    }

    // ---- requests -----------------------------------------------------------------------------

    /** Blocking: carries one Request to :vpn and returns its Response. Never throws. */
    @JvmStatic
    fun request(payload: ByteArray): ByteArray {
        val locale = Wire.locale(payload)
        if (Looper.myLooper() === Looper.getMainLooper()) return Wire.error(Msg.mainThread(locale), "internal")
        if (payload.size > VpnLimits.MAX_REQUEST) return Wire.error(Msg.tooLarge(locale), "invalidRequest")
        val action = Wire.action(payload)
        if (action == "connect") gate(locale)?.let { return it }
        return dispatch(payload, action, locale)
    }

    private fun dispatch(payload: ByteArray, action: String?, locale: String?): ByteArray {
        acquireHolder()
        try {
            var retried = false
            while (true) {
                when (val reply = roundTrip(payload, action == "traffic")) {
                    is Reply.Data -> return reply.bytes
                    is Reply.Pipe -> return readPipe(reply, locale)
                    Reply.Died -> {
                        if (!retried && action in IDEMPOTENT) {
                            retried = true
                            continue
                        }
                        return Wire.error(Msg.processDied(locale), "internal")
                    }
                    null -> return Wire.error(Msg.unavailable(locale), "internal")
                }
            }
        } finally {
            releaseHolder()
        }
    }

    private fun roundTrip(payload: ByteArray, traffic: Boolean): Reply? {
        // A live read can miss a tick while the service binds or handles another request.
        val svc = (if (traffic) synchronized(lock) { remote } else awaitRemote()) ?: return null
        val timeout = if (traffic) TRAFFIC_TIMEOUT_MS else REPLY_TIMEOUT_MS
        val ticket = tickets.incrementAndGet()
        val waiter = Waiter()
        waiters[ticket] = waiter
        try {
            svc.request(ticket, payload, callback)
        } catch (e: RemoteException) {
            waiters.remove(ticket)
            remoteLost(svc.asBinder())
            return Reply.Died
        } catch (e: RuntimeException) {
            waiters.remove(ticket)
            Log.w(TAG, "request not delivered: ${e.javaClass.simpleName}")
            return null
        }
        try {
            if (!waiter.done.await(timeout, TimeUnit.MILLISECONDS)) {
                waiters.remove(ticket)
                return null
            }
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            waiters.remove(ticket)
            return null
        }
        return waiter.reply
    }

    private fun readPipe(reply: Reply.Pipe, locale: String?): ByteArray {
        val length = reply.length
        if (length <= 0 || length > VpnLimits.MAX_REPLY) {
            runCatching { reply.fd.close() }
            return Wire.error(Msg.tooLarge(locale), "internal")
        }
        return try {
            ParcelFileDescriptor.AutoCloseInputStream(reply.fd).use { stream ->
                val buffer = ByteArray(length)
                var offset = 0
                while (offset < length) {
                    val n = stream.read(buffer, offset, length - offset)
                    if (n < 0) throw EOFException()
                    offset += n
                }
                buffer
            }
        } catch (e: IOException) {
            Wire.error(Msg.unavailable(locale), "internal")
        }
    }

    /** Replies from :vpn arrive here (binder thread of this process); only trusted callers. */
    private val callback: IControlCallback.Stub = object : IControlCallback.Stub() {
        override fun onResult(ticket: Long, data: ByteArray?) {
            if (!trusted()) return
            waiters.remove(ticket)?.complete(Reply.Data(data ?: ByteArray(0)))
        }

        override fun onResultPipe(ticket: Long, pipe: ParcelFileDescriptor?, length: Int) {
            if (pipe == null) return
            val waiter = if (trusted()) waiters.remove(ticket) else null
            if (waiter == null || !waiter.complete(Reply.Pipe(pipe, length))) {
                runCatching { pipe.close() }
            }
        }

        private fun trusted() = android.os.Binder.getCallingUid() == android.os.Process.myUid()
    }

    // ---- consent --------------------------------------------------------------------------------

    /**
     * Returns null when the VPN permission is in place (granted now or before), else the error
     * response to give to the caller. Never blocks the UI: the dialog is launched on the main
     * thread, this (worker) thread waits for its result.
     */
    private fun gate(locale: String?): ByteArray? {
        val ctx = context() ?: return Wire.error(Msg.unavailable(locale), "internal")
        val consent = try {
            VpnService.prepare(ctx)
        } catch (e: Exception) {
            return Wire.error(Msg.unavailable(locale), "internal")
        } ?: return null

        val wait: Wait
        var launcher: ActivityResultLauncher<Intent>? = null
        synchronized(lock) {
            val u = ui
            val l = u?.vpnLauncher
            if (u == null || l == null || !u.started) {
                return Wire.error(Msg.needsForeground(locale), "internal")
            }
            val existing = vpnWait
            if (existing != null) {
                wait = existing
            } else {
                wait = Wait()
                vpnWait = wait
                launcher = l
            }
        }
        launcher?.let { l ->
            main.post {
                try {
                    l.launch(consent)
                } catch (e: Exception) {
                    Log.w(TAG, "cannot show the VPN consent dialog: ${e.javaClass.simpleName}")
                    finishWait(takeVpnWait(), false)
                }
            }
        }
        val answered = try {
            wait.done.await(PERMISSION_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!answered) finishWait(takeVpnWait(), false)
        val granted = wait.ok && try {
            VpnService.prepare(ctx) == null
        } catch (e: Exception) {
            false
        }
        return if (granted) null else Wire.error(Msg.permissionDenied(locale), "cancelled")
    }

    private fun takeVpnWait(): Wait? = synchronized(lock) { vpnWait.also { vpnWait = null } }

    private fun finishWait(wait: Wait?, ok: Boolean) {
        wait ?: return
        wait.ok = ok
        wait.done.countDown()
    }

    private fun cancelWaits() {
        finishWait(takeVpnWait(), false)
    }

    // ---- connection to the :vpn process -------------------------------------------------------

    private fun context(): Context? = synchronized(lock) {
        appContext ?: VpnHost.application()?.also { appContext = it }
    }

    private val unbindRunnable = Runnable {
        synchronized(lock) {
            if (holders == 0 && bound) unbindLocked()
        }
    }

    private fun acquireHolder() {
        synchronized(lock) {
            holders++
            main.removeCallbacks(unbindRunnable)
            if (!bound) bindLocked()
        }
    }

    private fun releaseHolder() {
        synchronized(lock) {
            if (holders > 0) holders--
            // Delay: a rotation or quick reopen must not tear down and restart :vpn's service.
            if (holders == 0) main.postDelayed(unbindRunnable, UNBIND_DELAY_MS)
        }
    }

    private fun bindLocked() {
        val ctx = context() ?: return
        val ok = try {
            ctx.bindService(Intent(ctx, ControlService::class.java), connection, Context.BIND_AUTO_CREATE)
        } catch (e: SecurityException) {
            false
        }
        if (ok) {
            bound = true
        } else {
            runCatching { ctx.unbindService(connection) }
            bound = false
        }
    }

    private fun unbindLocked() {
        val ctx = appContext
        unlinkLocked()
        remote = null
        bound = false
        if (ctx != null) runCatching { ctx.unbindService(connection) }
    }

    private fun unlinkLocked() {
        val b = remoteBinder
        val d = remoteDeath
        if (b != null && d != null) runCatching { b.unlinkToDeath(d, 0) }
        remoteBinder = null
        remoteDeath = null
    }

    private fun awaitRemote(): IControlService? {
        var left = TimeUnit.MILLISECONDS.toNanos(BIND_TIMEOUT_MS)
        val end = System.nanoTime() + left
        synchronized(lock) {
            while (true) {
                remote?.let { return it }
                if (!bound) bindLocked()
                if (!bound) return null
                left = end - System.nanoTime()
                if (left <= 0) return null
                try {
                    TimeUnit.NANOSECONDS.timedWait(lock, left)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
            }
        }
        @Suppress("UNREACHABLE_CODE")
        return null
    }

    /** The :vpn process (or just its service) is gone: every request in flight fails now. */
    private fun remoteLost(binder: IBinder?) {
        synchronized(lock) {
            if (binder != null && binder !== remoteBinder) return
            unlinkLocked()
            remote = null
        }
        val pending = waiters.keys.toList()
        for (ticket in pending) waiters.remove(ticket)?.complete(Reply.Died)
    }

    private val connection: ServiceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            val death = IBinder.DeathRecipient { remoteLost(service) }
            try {
                service.linkToDeath(death, 0)
            } catch (e: RemoteException) {
                return // already dead: onServiceDisconnected follows and the system reconnects
            }
            synchronized(lock) {
                unlinkLocked()
                remote = IControlService.Stub.asInterface(service)
                remoteBinder = service
                remoteDeath = death
                lock.notifyAll()
            }
        }

        /** Process died or the service was destroyed; the connection stays and re-establishes itself. */
        override fun onServiceDisconnected(name: ComponentName) = remoteLost(null)

        /** The binding itself is dead (app updated / process of the service gone for good): rebind. */
        override fun onBindingDied(name: ComponentName) {
            remoteLost(null)
            synchronized(lock) {
                val ctx = appContext
                if (ctx != null) runCatching { ctx.unbindService(connection) }
                bound = false
                if (holders > 0) bindLocked()
            }
        }

        override fun onNullBinding(name: ComponentName) {
            Log.w(TAG, "control service refused the binding")
        }
    }
}
