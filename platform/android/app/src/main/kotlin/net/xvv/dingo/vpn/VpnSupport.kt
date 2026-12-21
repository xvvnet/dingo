package net.xvv.dingo.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.os.Process
import android.util.Log
import net.xvv.dingo.Native
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Sizes shared by both ends of the private control channel. */
internal object VpnLimits {
    /** Replies up to this size ride inside the binder transaction; larger ones use a pipe. */
    const val INLINE_REPLY = 48 * 1024

    /** Without a pipe the largest reply that is still sent inline (binder buffer is 1 MiB, shared). */
    const val MAX_INLINE_FALLBACK = 512 * 1024

    /** Largest reply (pipe capacity can be raised up to the system's pipe-max-size, 1 MiB). */
    const val MAX_REPLY = 1024 * 1024

    /** Largest serialized request accepted over the control channel. */
    const val MAX_REQUEST = 128 * 1024
}

/**
 * Every blocking Native.* call runs on one of these threads, never on the main thread and never
 * while a VpnHost lock is held: Native.request re-enters VpnHost.establish/stop/protect from the
 * very same thread, and the main thread must stay free to run the service lifecycle callbacks that
 * VpnHost.establish waits for.
 */
internal object Workers {
    private val counter = AtomicInteger()

    private fun factory(name: String) = ThreadFactory { r ->
        Thread(r, "$name-${counter.incrementAndGet()}").apply { isDaemon = true }
    }

    /** Native.request: control-plane requests, notification disconnect, system-started connects. */
    val control: ThreadPoolExecutor = ThreadPoolExecutor(
        6, 6, 30, TimeUnit.SECONDS, LinkedBlockingQueue(32), factory("dingo-vpn-control"),
    ).apply { allowCoreThreadTimeOut(true) }

    /** Native.networkChanged(), strictly serialized and coalesced. */
    val net: ThreadPoolExecutor = single("dingo-vpn-net")

    /** Native.revoke(): its own thread so a long-running connect can never delay a revocation. */
    val revoke: ThreadPoolExecutor = single("dingo-vpn-revoke")

    /** Periodic Native.status() for the notification. */
    val status: ScheduledThreadPoolExecutor =
        ScheduledThreadPoolExecutor(1, factory("dingo-vpn-status")).apply {
            setKeepAliveTime(30, TimeUnit.SECONDS)
            allowCoreThreadTimeOut(true)
            removeOnCancelPolicy = true
        }

    private fun single(name: String) = ThreadPoolExecutor(
        1, 1, 30, TimeUnit.SECONDS, LinkedBlockingQueue(), factory(name),
    ).apply { allowCoreThreadTimeOut(true) }
}

/** Coalesces bursts of default-network events into as few Native.networkChanged() calls as needed. */
internal object NetworkPump {
    private val pending = AtomicBoolean(false)

    fun poke() {
        pending.set(true)
        Workers.net.execute {
            while (pending.getAndSet(false)) {
                try {
                    Native.networkChanged()
                } catch (t: Throwable) {
                    Log.w("DingoVpn", "networkChanged failed: ${t.javaClass.simpleName}")
                }
            }
        }
    }
}

/** Identifies this process incarnation: differs after every :vpn (or UI) process restart. */
internal object ProcessEpoch {
    val value: Long = (Process.myPid().toLong() shl 32) xor (System.currentTimeMillis() and 0xFFFFFFFFL)
}

/** Tiny persisted state of the :vpn process, used to recover after the system killed it. */
internal object VpnPrefs {
    private const val FILE = "dingo_vpn_host"
    private const val WANT = "want_connected"
    private const val RESTARTS = "restarts"
    private const val RESTART_WINDOW_MS = 120_000L
    private const val RESTART_LIMIT = 3

    private fun sp(ctx: Context): SharedPreferences =
        ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** Whether the tunnel was up (or being brought up) when the process last died. Off the main thread. */
    fun wantConnected(ctx: Context): Boolean = sp(ctx).getBoolean(WANT, false)

    /** Synchronous so a kill right after still sees the value; call off the main thread. */
    @Synchronized
    @SuppressLint("ApplySharedPref")
    fun setWantConnected(ctx: Context, value: Boolean) {
        sp(ctx).edit().putBoolean(WANT, value).commit()
    }

    fun revoke(
        generation: Long,
        currentGeneration: () -> Long,
        revokeNative: (Long) -> Unit,
        clearWant: () -> Unit,
    ) {
        try {
            revokeNative(generation)
        } finally {
            // Native stop normally advances the generation and clears WANT. If JNI fails
            // first, serialize the fallback check and write with a new TUN's preference.
            synchronized(this) {
                if (currentGeneration() == generation) clearWant()
            }
        }
    }

    /** Crash-loop guard for sticky restarts: at most 3 recoveries per two minutes. */
    @SuppressLint("ApplySharedPref")
    fun allowStickyRestart(ctx: Context, now: Long = System.currentTimeMillis()): Boolean {
        val prefs = sp(ctx)
        val recent = (prefs.getString(RESTARTS, "") ?: "")
            .split(',')
            .mapNotNull { it.toLongOrNull() }
            .filter { now - it in 0..RESTART_WINDOW_MS }
        if (recent.size >= RESTART_LIMIT) {
            prefs.edit().putBoolean(WANT, false).putString(RESTARTS, "").commit()
            return false
        }
        prefs.edit().putString(RESTARTS, (recent + now).joinToString(",")).commit()
        return true
    }
}

/** Parsed view of a status reply (HostResponse JSON, or a Response snapshot JSON). */
internal data class WireStatus(
    val state: String,
    val configured: Boolean?,
    val connectedAt: Long?,
    val uploaded: Long,
    val downloaded: Long,
    val error: String?,
    /**
     * Whether an account is signed in: only a full status snapshot says so (`account` present, null when signed
     * out); the compact HostResponse has no such field, which is `null` here, not "signed out".
     */
    val signedIn: Boolean? = null,
    /** The ControlErrorKind wire name of `error`, when the reply names one. */
    val errorKind: String? = null,
) {
    val active get() = state == "connected" || state == "connecting"
    val idle get() = state == "disconnected" || state == "error"
}

internal object Wire {
    val STATUS: ByteArray = """{"action":"status"}""".toByteArray(Charsets.UTF_8)
    val CONNECT: ByteArray = """{"action":"connect"}""".toByteArray(Charsets.UTF_8)
    val DISCONNECT: ByteArray = """{"action":"disconnect"}""".toByteArray(Charsets.UTF_8)

    /** The request's `action`, or null when the payload is not a JSON object with one. */
    fun action(payload: ByteArray): String? = try {
        JSONObject(String(payload, Charsets.UTF_8)).optString("action", "").ifEmpty { null }
    } catch (_: Exception) {
        null
    }

    fun locale(payload: ByteArray): String? = try {
        JSONObject(String(payload, Charsets.UTF_8)).optString("locale", "").ifEmpty { null }
    } catch (_: Exception) {
        null
    }

    /**
     * Response::Error shape (`kind: "error"`), what the UI process hands to JS when the request
     * could not even reach the control plane. `errorKind` uses the ControlErrorKind wire names.
     */
    fun error(message: String, kind: String): ByteArray = JSONObject()
        .put("kind", "error")
        .put("error", message)
        .put("requestId", 0)
        .put("errorKind", kind)
        .toString()
        .toByteArray(Charsets.UTF_8)

    /**
     * Accepts `{"state":..}` (HostResponse), `{"snapshot":{"state":..}}` or
     * `{"kind":"snapshot","snapshot":{..}}`. Never logs or retains anything but the few fields.
     */
    fun parse(bytes: ByteArray?): WireStatus? {
        if (bytes == null || bytes.isEmpty()) return null
        return try {
            val root = JSONObject(String(bytes, Charsets.UTF_8))
            val src = root.optJSONObject("snapshot") ?: root
            val state = src.optString("state", "").ifEmpty { return null }
            WireStatus(
                state = state,
                configured = if (src.has("configured") && !src.isNull("configured")) src.optBoolean("configured") else null,
                connectedAt = if (src.has("connectedAt") && !src.isNull("connectedAt")) src.optLong("connectedAt") else null,
                uploaded = src.optLong("uploaded", 0),
                downloaded = src.optLong("downloaded", 0),
                error = if (src.has("error") && !src.isNull("error")) src.optString("error").ifEmpty { null } else null,
                signedIn = if (src.has("account")) !src.isNull("account") && src.optString("account").isNotEmpty() else null,
                errorKind = if (src.has("errorKind") && !src.isNull("errorKind")) src.optString("errorKind").ifEmpty { null } else null,
            )
        } catch (_: Exception) {
            null
        }
    }
}

/** User-facing strings the native layer must produce itself (no resources of its own). */
internal object Msg {
    private fun zh(locale: String?): Boolean =
        (locale ?: Locale.getDefault().toLanguageTag()).lowercase(Locale.ROOT).startsWith("zh")

    fun tr(locale: String?, zh: String, en: String) = if (zh(locale)) zh else en

    fun permissionDenied(l: String?) = tr(l, "未授予 VPN 权限，连接已取消。", "VPN permission was not granted; the connection was cancelled.")
    fun needsForeground(l: String?) = tr(l, "请先打开 Dingo 并授予 VPN 权限。", "Open Dingo to grant the VPN permission first.")
    fun processDied(l: String?) = tr(l, "Dingo 的后台进程意外结束，请重试。", "Dingo's background process stopped unexpectedly; please try again.")
    fun unavailable(l: String?) = tr(l, "无法连接 Dingo 的后台服务，请重试。", "Could not reach Dingo's background service; please try again.")
    fun busy(l: String?) = tr(l, "Dingo 正忙，请稍后重试。", "Dingo is busy; please try again shortly.")
    fun tooLarge(l: String?) = tr(l, "请求或响应过大。", "The request or response was too large.")
    fun mainThread(l: String?) = tr(l, "内部错误：不能在主线程发送请求。", "Internal error: requests must not run on the main thread.")
}
