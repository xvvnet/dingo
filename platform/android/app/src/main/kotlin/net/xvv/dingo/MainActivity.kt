package net.xvv.dingo

import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import com.longbridge.nsh.DingoNsh
import com.longbridge.nsh.NshView
import net.xvv.dingo.components.NotificationSettings
import net.xvv.dingo.components.QRScanner
import net.xvv.dingo.vpn.VpnClient

/**
 * The only activity: it hosts the NSH view that runs the Mobile.tsx bundle, and forwards what the system hands the
 * app (setup deep links, the back button) to it. No VPN, credential or request logic lives here.
 */
class MainActivity : ComponentActivity() {
    private var nsh: NshView? = null
    private lateinit var notificationPermission: NotificationPermission

    private val back = object : OnBackPressedCallback(true) {
        override fun handleOnBackPressed() {
            // NSH's own back handling (the JS BackHandler) takes the press first; when the app has nothing to go
            // back to, Back leaves the app in the background, like a launcher activity on current Android.
            if (nsh?.handleBack() != true) moveTaskToBack(true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The VPN-permission launcher and the control binding must be registered before the activity is STARTED.
        VpnClient.attach(this)
        notificationPermission = NotificationPermission(this)
        onBackPressedDispatcher.addCallback(this, back)

        val view = DingoNsh.create(this)
        nsh = view
        view.setErrorListener { message -> Log.e(TAG, "NSH error: ${message.take(MAX_LOGGED_ERROR)}") }
        // Component names are registered per NshView and must exist before the app that mounts them starts.
        QRScanner.register(view, this)
        NotificationSettings.register(view, this)
        view.setParams(mapOf("qrScanner" to true, "notificationSettings" to true))
        setContentView(view)

        // A cold start by a setup link: queued until the app listens (`UrlScheme.on("open")`).
        if (savedInstanceState == null) deliver(intent)

        if (!view.loadAssetBundle(BUNDLE_DIR)) {
            // NshView already reported why to the error listener; there is nothing to run.
            Log.e(TAG, "the app bundle could not be loaded")
        }

        lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) = notificationPermission.requestOnce()
        })
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        deliver(intent)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        nsh?.let { DingoNsh.configurationChanged(this, it) }
    }

    override fun onDestroy() {
        VpnClient.detach(this)
        nsh?.destroy()
        nsh = null
        super.onDestroy()
    }

    /**
     * A dingo://setup link (the manifest filter or any explicit VIEW intent) goes to the app, which validates and
     * asks the user to confirm it. Only the setup form the scanner accepts is passed on, and it is never logged
     * (it carries the server key). A notification press is NSH's own.
     */
    private fun deliver(intent: Intent?) {
        val view = nsh ?: return
        if (intent == null) return
        view.handleNotificationIntent(intent)
        if (intent.action != Intent.ACTION_VIEW) return
        val link = intent.dataString?.let(QRScanner::normalizedSetupLink) ?: return
        view.openUrl(link)
        // Consumed: a later re-delivery of this Intent must not replay the link.
        intent.data = null
    }

    private companion object {
        const val TAG = "Dingo"
        const val BUNDLE_DIR = "nsh"
        const val MAX_LOGGED_ERROR = 400
    }
}
