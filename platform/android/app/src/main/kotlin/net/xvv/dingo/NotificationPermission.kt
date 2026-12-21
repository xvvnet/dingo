package net.xvv.dingo

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/**
 * Android 13+ shows the VPN notification (and update notices) only after the user allows it. The VPN keeps
 * working without it, so this never blocks anything: the system dialog is shown once, never again after an
 * answer, and the connect path does not wait for it. A user who said no (or who turned the notifications off later)
 * is not asked again; Settings offers [settingsIntent] instead, which only the user's own tap opens.
 */
internal class NotificationPermission(private val activity: ComponentActivity) {
    // Registered during onCreate, before the activity is STARTED, as the Activity Result API requires.
    private val launcher: ActivityResultLauncher<String> =
        activity.registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* only asked once */ }

    /** On the first Android 13+ start, ask only if the permission is missing. */
    fun requestOnce() {
        val prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val request = consumeRequest(Build.VERSION.SDK_INT, isGranted(activity), prefs.getBoolean(KEY_HANDLED, false)) {
            prefs.edit().putBoolean(KEY_HANDLED, true).apply()
        }
        if (request) launcher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    companion object {
        private const val PREFS = "dingo_host"
        // Keep the original key so a previous denial still counts.
        private const val KEY_HANDLED = "notification_permission_asked"

        internal fun consumeRequest(sdk: Int, granted: Boolean, handled: Boolean, markHandled: () -> Unit): Boolean {
            if (sdk < Build.VERSION_CODES.TIRAMISU || handled) return false
            // A pre-grant also settles the decision. A later revocation is the user's choice.
            markHandled()
            return !granted
        }

        /**
         * Whether the app's notifications can show now: the permission on Android 13+ and the app's switch in the
         * system's notification settings (what a user turns off there, or in a denied dialog).
         */
        fun enabled(context: Context): Boolean = NotificationManagerCompat.from(context).areNotificationsEnabled()

        /**
         * The system page of this app's notifications: the one place a user who denied or switched them off can
         * turn them back on, with no new permission asked.
         */
        fun settingsIntent(packageName: String): Intent =
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)

        /** The app's general system page, for a system that has no page of notifications of its own. */
        fun detailsIntent(packageName: String): Intent =
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))

        fun isGranted(context: Context): Boolean =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
    }
}
