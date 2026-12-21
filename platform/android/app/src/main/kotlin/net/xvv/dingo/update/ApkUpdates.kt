package net.xvv.dingo.update

import android.app.Application
import android.os.Build
import net.xvv.dingo.BuildConfig
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/**
 * Process-global Android in-app update entrypoint called by `DingoApplication` (`init`) and
 * Rust JNI (`request`, forwarding `Dingo.androidUpdate`).
 *
 * UI process only. Never trusts URLs supplied from JavaScript; `serverUrl` is supplied by the
 * native layer from the currently configured Dingo server metadata (or empty for direct GitHub).
 */
object ApkUpdates {
    private val engineRef = AtomicReference<UpdateEngine?>(null)

    @JvmStatic
    fun init(application: Application) {
        if (engineRef.get() != null) return
        val appContext = application.applicationContext
        val stagingDir = File(appContext.filesDir, "updates")
        val userAgent = "Dingo/${BuildConfig.VERSION_NAME} (Android ${Build.VERSION.RELEASE}; API ${Build.VERSION.SDK_INT})"

        val engine = UpdateEngine(
            publicKeyProvider = { BuildConfig.UPDATE_PUBLIC_KEY },
            store = ApkUpdateStore(stagingDir),
            transport = HttpUrlConnectionUpdateTransport(userAgent = userAgent),
            inspector = AndroidApkPackageInspector(appContext),
            installer = AndroidApkPackageInstaller(appContext),
        )
        if (engineRef.compareAndSet(null, engine)) {
            engine.initializeCleanup()
        }
    }

    @JvmStatic
    fun request(action: String, serverUrl: String): String {
        val engine = engineRef.get()
            ?: return UpdateSnapshot(
                state = UpdateState.ERROR,
                error = "Android updater has not been initialized.",
            ).toJson()
        return try {
            engine.request(action, serverUrl).toJson()
        } catch (e: Exception) {
            UpdateSnapshot(
                state = UpdateState.ERROR,
                error = e.message ?: "Unexpected Android update error.",
            ).toJson()
        }
    }

    internal fun onInstallEvent(event: InstallCallbackEvent) {
        engineRef.get()?.onInstallEvent(event)
    }
}
