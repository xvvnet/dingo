package net.xvv.dingo.components

import android.content.ActivityNotFoundException
import android.view.View
import androidx.activity.ComponentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import com.longbridge.nsh.NshComponent
import com.longbridge.nsh.NshComponentContext
import com.longbridge.nsh.NshView
import net.xvv.dingo.NotificationPermission

/**
 * Settings' notification row: whether the app's notifications can show, and a way to the system page that turns them
 * on. It draws nothing. It reports `state` ({ enabled }) when it appears and every time the app comes back to the
 * front (the user may have changed it in the system page), never asks for the permission, and opens the system page
 * only for the `openSettings` command, which is the user's own press.
 */
object NotificationSettings {
    const val NAME = "dingo.notification-settings"

    fun register(view: NshView, activity: ComponentActivity) {
        view.registerComponent(NAME) { context -> NotificationSettingsComponent(context, activity) }
    }
}

internal class NotificationSettingsComponent(
    private val host: NshComponentContext,
    private val activity: ComponentActivity,
) : NshComponent, DefaultLifecycleObserver {
    private val anchor = View(activity).apply {
        addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = report()
            override fun onViewDetachedFromWindow(v: View) {}
        })
    }
    private var finished = false

    init {
        activity.lifecycle.addObserver(this)
    }

    override fun view(): View = anchor

    override fun setProp(name: String, value: Any?) {}

    override fun onResume(owner: LifecycleOwner) = report()

    override fun command(name: String, args: Any?) {
        if (finished || name != "openSettings") return
        val pkg = activity.packageName
        try {
            activity.startActivity(NotificationPermission.settingsIntent(pkg))
        } catch (_: ActivityNotFoundException) {
            try {
                activity.startActivity(NotificationPermission.detailsIntent(pkg))
            } catch (_: ActivityNotFoundException) {
                // No settings page at all: the row stays, nothing else to do.
            }
        }
    }

    override fun destroy() {
        finished = true
        activity.lifecycle.removeObserver(this)
    }

    private fun report() {
        if (finished) return
        host.emit("state", mapOf("enabled" to NotificationPermission.enabled(activity)))
    }
}
