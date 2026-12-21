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
 * It only connects when the VPN permission already exists, the service is set up and an account is signed in;
 * otherwise a tap opens the app, which owns the consent dialog, the service setup and the sign-in ([TilePolicy]).
 * Whether the service is set up and an account is signed in is only in the full status snapshot
 * (`Native.request(status)`), not in the compact `Native.status()`; a tile that has not learned both yet opens the
 * app rather than connect blind. Nothing blocking runs on the main thread: every Native.request goes through
 * [Workers.control].
 */
class DingoTileService : TileService() {
    private val main = Handler(Looper.getMainLooper())

    private var listening = false
    private var busy = false
    private var state = ""
    private var known = TileKnowledge()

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
        // The consent check only matters for a connect, and a tunnel that is up needs no consent to be turned off.
        val consent = !active && needsConsent()
        when (TilePolicy.tap(state, known, consent)) {
            TileTap.Disconnect -> act(Wire.DISCONNECT)
            TileTap.OpenApp -> openApp()
            TileTap.Connect -> if (isLocked) unlockAndRun { act(Wire.CONNECT) } else act(Wire.CONNECT)
        }
    }

    // ---- actions ------------------------------------------------------------------------------

    private fun act(request: ByteArray) {
        busy = true
        state = if (request === Wire.CONNECT) "connecting" else "disconnecting"
        render()
        submit(openAppIfNeeded = request === Wire.CONNECT) {
            val reply = Wire.parse(Native.request(request))
            TilePolicy.settle(Wire.parse(Native.status()), reply)
        }
    }

    private fun refresh() {
        if (busy) return
        // An idle tunnel has no traffic lists to build, so the full snapshot (which alone says whether the service
        // is set up and an account is signed in) is cheap; a live one is read in its compact form.
        val up = state == "connected" || state == "connecting"
        submit {
            val compact = Wire.parse(Native.status())
            if (up) compact else TilePolicy.settle(compact, Wire.parse(Native.request(Wire.STATUS)))
        }
    }

    /**
     * Runs `block` (blocking Native calls) off the main thread, then renders what it returned. `openAppIfNeeded`:
     * a connect that came back saying the service, the sign-in or the device's grant is gone sends the user to the
     * app that can put it right, as a tap would have.
     */
    private fun submit(openAppIfNeeded: Boolean = false, block: () -> WireStatus?) {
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
                    if (openAppIfNeeded && TilePolicy.connectNeedsApp(result)) openApp()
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
        known = known.with(status)
        render()
    }

    private fun render() {
        val tile = qsTile ?: return
        val (tileState, subtitle) = when (state) {
            "connected" -> Tile.STATE_ACTIVE to Msg.tr(null, "已连接", "Connected")
            "connecting" -> Tile.STATE_ACTIVE to Msg.tr(null, "正在连接…", "Connecting…")
            "disconnecting" -> Tile.STATE_INACTIVE to Msg.tr(null, "正在断开…", "Disconnecting…")
            "error" -> Tile.STATE_INACTIVE to Msg.tr(null, "连接出错", "Error")
            else -> Tile.STATE_INACTIVE to when (TilePolicy.hint(known)) {
                TilePolicy.Hint.SetUp -> Msg.tr(null, "需要设置服务", "Set up service")
                TilePolicy.Hint.SignIn -> Msg.tr(null, "需要登录", "Sign in")
                null -> Msg.tr(null, "未连接", "Off")
            }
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
