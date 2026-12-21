package net.xvv.dingo.tile

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import net.xvv.dingo.Native
import net.xvv.dingo.R
import net.xvv.dingo.vpn.Msg
import net.xvv.dingo.vpn.Wire
import net.xvv.dingo.vpn.Workers
import net.xvv.dingo.vpn.WireStatus
import java.util.concurrent.RejectedExecutionException

/**
 * Quick Settings tile. It runs in the `:vpn` process, next to the single OperatorManager, and uses
 * the very same action JSON (status/connect/disconnect) as the notification and the app, so it
 * cannot disagree with them.
 *
 * It only connects when the VPN permission already exists and an account is set up; otherwise a
 * tap opens the app, which owns the consent dialog and the sign-in. Nothing blocking runs on the
 * main thread: every Native.request goes through [Workers.control].
 */
class DingoTileService : TileService() {
    private val main = Handler(Looper.getMainLooper())

    private var listening = false
    private var busy = false
    private var state = ""
    private var configured: Boolean? = null

    private val poll = object : Runnable {
        override fun run() {
            if (!listening) return
            refresh()
            main.postDelayed(this, POLL_MS)
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        listening = true
        render()
        main.removeCallbacks(poll)
        main.post(poll)
    }

    override fun onStopListening() {
        listening = false
        main.removeCallbacks(poll)
        super.onStopListening()
    }

    override fun onDestroy() {
        listening = false
        main.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (busy) return
        val active = state == "connected" || state == "connecting"
        when {
            active -> act(Wire.DISCONNECT)
            configured == false -> openApp()
            needsConsent() -> openApp()
            isLocked -> unlockAndRun { act(Wire.CONNECT) }
            else -> act(Wire.CONNECT)
        }
    }

    // ---- actions ------------------------------------------------------------------------------

    private fun act(request: ByteArray) {
        busy = true
        state = if (request === Wire.CONNECT) "connecting" else "disconnecting"
        render()
        submit {
            Native.request(request)
            Wire.parse(Native.status())
        }
    }

    private fun refresh() {
        if (busy) return
        submit { Wire.parse(Native.status()) }
    }

    /** Runs `block` (blocking Native calls) off the main thread, then renders what it returned. */
    private fun submit(block: () -> WireStatus?) {
        try {
            Workers.control.execute {
                val result = try {
                    block()
                } catch (t: Throwable) {
                    Log.w(TAG, "tile request failed: ${t.javaClass.simpleName}")
                    null
                }
                main.post {
                    busy = false
                    apply(result)
                }
            }
        } catch (_: RejectedExecutionException) {
            busy = false
        }
    }

    private fun needsConsent(): Boolean = try {
        VpnService.prepare(this) != null
    } catch (_: Exception) {
        true
    }

    private fun openApp() {
        val intent = packageManager.getLaunchIntentForPackage(packageName)
            ?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) ?: return
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT),
            )
        } else {
            // Below Android 14 only the Intent form exists.
            @Suppress("DEPRECATION")
            @SuppressLint("StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(intent)
        }
    }

    // ---- rendering ----------------------------------------------------------------------------

    private fun apply(status: WireStatus?) {
        state = status?.state ?: ""
        configured = status?.configured
        render()
    }

    private fun render() {
        val tile = qsTile ?: return
        val (tileState, subtitle) = when (state) {
            "connected" -> Tile.STATE_ACTIVE to Msg.tr(null, "已连接", "Connected")
            "connecting" -> Tile.STATE_ACTIVE to Msg.tr(null, "正在连接…", "Connecting…")
            "disconnecting" -> Tile.STATE_INACTIVE to Msg.tr(null, "正在断开…", "Disconnecting…")
            "error" -> Tile.STATE_INACTIVE to Msg.tr(null, "连接出错", "Error")
            else -> Tile.STATE_INACTIVE to Msg.tr(null, "未连接", "Off")
        }
        tile.state = tileState
        tile.subtitle = subtitle
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile)
        tile.updateTile()
    }

    private companion object {
        const val TAG = "DingoTile"
        const val POLL_MS = 3_000L
    }
}
