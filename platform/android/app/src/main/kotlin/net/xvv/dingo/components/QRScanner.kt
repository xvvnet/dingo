package net.xvv.dingo.components

import android.Manifest
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import com.longbridge.nsh.NshComponent
import com.longbridge.nsh.NshComponentContext
import com.longbridge.nsh.NshView
import java.util.UUID
import java.util.concurrent.Executors

/** The activity owns this NshView and destroys it with its components on recreation. */
object QRScanner {
    const val NAME = "dingo.qr-scanner"

    fun register(view: NshView, activity: ComponentActivity) {
        view.registerComponent(NAME) { context -> QRScannerComponent(context, activity) }
    }

    /** A Dingo setup link as the iOS scanner accepts one, or null: same prefix, same size limit. */
    @JvmStatic
    fun normalizedSetupLink(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > 4096) return null
        val lower = trimmed.lowercase()
        return if (lower.startsWith("dingo://setup?") || lower.startsWith("dingo://setup/?")) trimmed else null
    }
}

/**
 * One scan per dialog. Only a setup link crosses into NSH, where readLink validates it and fills the
 * form for confirmation. A denied or unavailable camera leaves the system image picker usable.
 */
internal class QRScannerComponent(
    private val host: NshComponentContext,
    private val activity: ComponentActivity,
) : NshComponent, DefaultLifecycleObserver {
    private val main = ContextCompat.getMainExecutor(activity)
    private val worker = Executors.newSingleThreadExecutor()
    private val decoder = QRDecoder()
    private val camera = QRCamera(activity, worker, decoder)
    private var active = false
    private var finished = false
    private var reportedInvalid = false
    private var denied = false
    private var launcher: ActivityResultLauncher<*>? = null
    private var reading = false
    private var photoResult: List<String>? = null

    init {
        camera.view.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = resume()
            override fun onViewDetachedFromWindow(v: View) = camera.stop()
        })
        activity.lifecycle.addObserver(this)
    }

    override fun view(): View = camera.view

    override fun setProp(name: String, value: Any?) {
        if (name != "active") return
        active = value == true
        if (active) resume() else camera.stop()
    }

    override fun onResume(owner: LifecycleOwner) = resume()

    override fun onPause(owner: LifecycleOwner) = camera.stop()

    override fun destroy() {
        finished = true
        activity.lifecycle.removeObserver(this)
        launcher?.unregister()
        launcher = null
        photoResult = null
        camera.stop()
        worker.shutdown()
    }

    private fun visible() = active && !finished && camera.view.isAttachedToWindow &&
        activity.lifecycle.currentState == Lifecycle.State.RESUMED

    override fun command(name: String, args: Any?) {
        if (!visible() || launcher != null || reading) return
        when (name) {
            "pickImage" -> launch(
                ActivityResultContracts.PickVisualMedia(),
                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
                onFailure = {
                    imageStatus("unavailable")
                    resume()
                },
            ) { uri ->
                if (uri == null) imageStatus("cancelled") else readPhoto(uri)
            }
            "requestCamera" -> launch(
                ActivityResultContracts.RequestPermission(),
                Manifest.permission.CAMERA,
                onFailure = { error("unavailable") },
            ) { granted -> denied = !granted }
            "openSettings" -> launch(
                ActivityResultContracts.StartActivityForResult(),
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", activity.packageName, null)),
                onFailure = { error("blocked") },
            ) { /* Recheck the permission on return, regardless of the result code. */ }
            "retry" -> resume()
        }
    }

    // The dialog mounts after STARTED. Register directly on the registry and unregister on result or destruction.
    private fun <I, O> launch(
        contract: ActivityResultContract<I, O>,
        input: I,
        onFailure: () -> Unit,
        receive: (O) -> Unit,
    ) {
        camera.stop()
        try {
            // A result restored by Android after process death must never go to a newly opened scanner.
            val key = "net.xvv.dingo.qr.${UUID.randomUUID()}"
            val request = activity.activityResultRegistry.register(key, contract) { result ->
                launcher?.unregister()
                launcher = null
                if (finished) return@register
                receive(result)
                resume()
            }
            launcher = request
            request.launch(input)
        } catch (_: Exception) {
            launcher?.unregister()
            launcher = null
            onFailure()
        }
    }

    private fun readPhoto(uri: Uri) {
        reading = true
        imageStatus("reading")
        worker.execute {
            val payloads = try {
                decodePhoto(activity.contentResolver, uri, decoder)
            } catch (_: Exception) {
                // Revoked grants, unreadable streams and malformed images are ordinary invalid selections.
                emptyList()
            } catch (_: OutOfMemoryError) {
                emptyList()
            }
            main.execute deliver@{
                if (finished) return@deliver
                reading = false
                photoResult = payloads
                resume()
            }
        }
    }

    private fun resume() {
        if (!visible() || launcher != null || reading) return
        // A picker result can arrive before onResume. Never deliver a link to a hidden dialog.
        photoResult?.let { payloads ->
            photoResult = null
            if (accept(payloads)) return
            imageStatus("invalid")
        }

        if (!activity.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            error("unavailable")
            return
        }
        if (ContextCompat.checkSelfPermission(activity, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            when {
                activity.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) -> error("permission")
                denied -> error("blocked")
                else -> cameraStatus("prompt")
            }
            return
        }
        denied = false
        camera.start(
            onReady = { cameraStatus("ready") },
            onFailure = { error("unavailable") },
            onCodes = { payloads ->
                if (!accept(payloads) && !reportedInvalid) {
                    reportedInvalid = true
                    host.emit("invalid", null)
                }
            },
        )
    }

    private fun accept(payloads: List<String>): Boolean {
        val link = payloads.firstNotNullOfOrNull(QRScanner::normalizedSetupLink) ?: return false
        finished = true
        camera.stop()
        camera.view.performHapticFeedback(
            if (Build.VERSION.SDK_INT >= 30) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.CONTEXT_CLICK,
        )
        host.emit("scan", mapOf("link" to link))
        return true
    }

    private fun error(reason: String) = host.emit("error", mapOf("reason" to reason))

    private fun cameraStatus(state: String) = host.emit("camera", mapOf("state" to state))

    private fun imageStatus(state: String) = host.emit("image", mapOf("state" to state))
}

// Decode the temporary picker grant directly, off the UI thread. ImageDecoder applies EXIF orientation.
// Limit both the software bitmap and the pixel copy even for full-resolution camera photos.
private fun decodePhoto(resolver: ContentResolver, uri: Uri, reader: QRDecoder): List<String> {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT)
    val source = ImageDecoder.createSource(resolver, uri)
    val bitmap = ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val size = info.size
        val longest = maxOf(size.width, size.height)
        if (longest > MAX_PHOTO_SIDE) {
            val scale = MAX_PHOTO_SIDE.toDouble() / longest
            decoder.setTargetSize(maxOf(1, (size.width * scale).toInt()), maxOf(1, (size.height * scale).toInt()))
        }
    }
    val width = bitmap.width
    val height = bitmap.height
    val pixels = try {
        IntArray(width * height).also { bitmap.getPixels(it, 0, width, 0, 0, width, height) }
    } finally {
        bitmap.recycle()
    }
    return reader.photo(pixels, width, height)
}

private const val MAX_PHOTO_SIDE = 2048
