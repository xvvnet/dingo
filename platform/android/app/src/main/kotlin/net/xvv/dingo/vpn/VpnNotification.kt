package net.xvv.dingo.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import net.xvv.dingo.R
import java.util.Locale

/**
 * Foreground notification of the running VPN. Content comes only from Native.status() (state,
 * counters, error text of the control plane); never from live rows, payloads or addresses.
 */
internal object VpnNotification {
    const val CHANNEL_ID = "dingo_vpn"

    fun ensureChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            Msg.tr(null, "VPN 状态", "VPN status"),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setShowBadge(false)
            description = Msg.tr(null, "显示 Dingo VPN 的连接状态。", "Shows the state of the Dingo VPN connection.")
        }
        nm.createNotificationChannel(channel)
    }

    /** What makes two notifications visibly different (counters are bucketed to limit churn). */
    fun key(status: WireStatus?): String = if (status == null) {
        "none"
    } else {
        "${status.state}|${status.error}|${status.connectedAt}|${status.uploaded shr 18}|${status.downloaded shr 18}"
    }

    fun build(ctx: Context, status: WireStatus?): Notification {
        val title = Msg.tr(null, "Dingo VPN", "Dingo VPN")
        val state = status?.state
        val text = when (state) {
            "connected" -> Msg.tr(null, "已连接", "Connected") + (status?.let { traffic(it) } ?: "")
            "connecting" -> Msg.tr(null, "正在连接…", "Connecting…")
            "disconnecting" -> Msg.tr(null, "正在断开…", "Disconnecting…")
            "error" -> status?.error?.takeIf { it.isNotBlank() }?.take(160)
                ?: Msg.tr(null, "连接出错", "Connection error")
            "disconnected" -> Msg.tr(null, "未连接", "Disconnected")
            else -> Msg.tr(null, "正在准备…", "Preparing…")
        }
        val builder = NotificationCompat.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_dingo)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        launchIntent(ctx)?.let { builder.setContentIntent(it) }
        val since = status?.connectedAt
        if (state == "connected" && since != null && since > 0) {
            builder.setShowWhen(true).setWhen(since).setUsesChronometer(true)
        }
        if (state == "connected" || state == "connecting") {
            builder.addAction(
                0,
                Msg.tr(null, "断开", "Disconnect"),
                PendingIntent.getService(
                    ctx,
                    REQUEST_DISCONNECT,
                    Intent(ctx, DingoVpnService::class.java).setAction(DingoVpnService.ACTION_DISCONNECT),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        }
        return builder.build()
    }

    private fun traffic(status: WireStatus): String {
        if (status.uploaded <= 0 && status.downloaded <= 0) return ""
        return "  ↑ ${bytes(status.uploaded)}  ↓ ${bytes(status.downloaded)}"
    }

    private fun bytes(n: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var v = n.toDouble()
        var i = 0
        while (v >= 1024 && i < units.lastIndex) {
            v /= 1024
            i++
        }
        return if (i == 0) "$n B" else String.format(Locale.ROOT, "%.1f %s", v, units[i])
    }

    private fun launchIntent(ctx: Context): PendingIntent? {
        val intent = ctx.packageManager.getLaunchIntentForPackage(ctx.packageName) ?: return null
        return PendingIntent.getActivity(
            ctx,
            REQUEST_OPEN,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private const val REQUEST_OPEN = 1
    private const val REQUEST_DISCONNECT = 2
}
