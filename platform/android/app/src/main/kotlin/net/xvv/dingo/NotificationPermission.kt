package net.xvv.dingo

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat

/**
 * Android 13+ shows the VPN notification (and update notices) only after the user allows it. The VPN keeps
 * working without it, so this never blocks anything: the system dialog is shown once, never again after an
 * answer, and the connect path does not wait for it.
 */
internal class NotificationPermission(private val activity: ComponentActivity) {
    // Registered during onCreate, before the activity is STARTED, as the Activity Result API requires.
    private val launcher: ActivityResultLauncher<String> =
        activity.registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* only asked once */ }

    /** Shows the system dialog the first time the app is in front without the permission. */
    fun requestOnce() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || isGranted(activity)) return
        val prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_ASKED, false)) return
        prefs.edit().putBoolean(KEY_ASKED, true).apply()
        launcher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    companion object {
        private const val PREFS = "dingo_host"
        private const val KEY_ASKED = "notification_permission_asked"

        fun isGranted(context: Context): Boolean =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
    }
}
