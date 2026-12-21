package net.xvv.dingo.components

import android.Manifest
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.os.Build
import android.util.Size
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import com.longbridge.nsh.NshComponent
import com.longbridge.nsh.NshComponentContext
import com.longbridge.nsh.NshView
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * The setup-code scanner the mobile UI mounts as `nativeComponent("dingo.qr-scanner")`: the same name, props
 * (`active`) and events (`scan { link }`, `invalid`, `error { reason: "permission" | "unavailable" }`) as the iOS one.
 *
 * Everything is local: CameraX previews the back camera, bundled ML Kit reads QR codes on the device, and a code
 * is handed to the UI only when it is a Dingo setup link. No network, no Play services, no image leaves the component,
 * and the scanned text is never logged.
 */
object QRScanner {
    const val NAME = "dingo.qr-scanner"

    /**
     * Registers the component on the app's [NshView]; once per view, before the app that mounts it starts. NSH
     * registers components per view (there is no global registry on Android), so the activity that makes the view calls this.
     */
    @JvmStatic
    fun register(view: NshView) {
        view.registerComponent(NAME) { context -> QRScannerComponent(context) }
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

private enum class Failure(val reason: String) { PERMISSION("permission"), UNAVAILABLE("unavailable") }

/** One camera session per mounted scanner. The NSH dialog owns presentation, cancellation and the setup confirmation. */
internal class QRScannerComponent(private val host: NshComponentContext) : NshComponent {
    private val context: Context = host.context
    private val mainExecutor = ContextCompat.getMainExecutor(context)
    private val preview = PreviewView(context).apply {
        // A texture, not a surface: the scanner sits in NSH's clipped, moved and layered boxes.
        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        scaleType = PreviewView.ScaleType.FILL_CENTER
    }
    private val root = FrameLayout(context).apply {
        setBackgroundColor(0xFF000000.toInt())
        addView(preview, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        addView(GuideView(context), ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
    }

    private var analysisExecutor: ExecutorService? = null
    private var scanner: BarcodeScanner? = null
    private var provider: ProcessCameraProvider? = null
    private var previewCase: Preview? = null
    private var analysisCase: ImageAnalysis? = null
    private var launcher: ActivityResultLauncher<String>? = null

    private var active = false
    private var starting = false
    private var finished = false
    private var destroyed = false
    private var reportedInvalid = false

    init {
        // NSH moves a view between parents without telling the component: a move is a detach and an attach, so the
        // camera pauses on the first and resumes on the second, and only a result or an error ends the scan for good.
        root.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = startIfVisible()
            override fun onViewDetachedFromWindow(v: View) = release()
        })
    }

    override fun view(): View = root

    override fun setProp(name: String, value: Any?) {
        if (name != "active") return
        active = value == true
        if (active) startIfVisible() else release()
    }

    override fun destroy() {
        destroyed = true
        finished = true
        release()
        launcher?.unregister()
        launcher = null
        scanner?.close()
        scanner = null
        analysisExecutor?.shutdown()
        analysisExecutor = null
    }

    private fun startIfVisible() {
        if (!active || starting || finished || destroyed || !root.isAttachedToWindow) return
        starting = true
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            fail(Failure.UNAVAILABLE)
            return
        }
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            bindCamera()
        } else {
            askPermission()
        }
    }

    /** Asks the foreground activity for the camera, once; the answer comes back through its result registry. */
    private fun askPermission() {
        val activity = activityOf(context)
        if (activity == null) {
            fail(Failure.UNAVAILABLE)
            return
        }
        launcher?.unregister()
        launcher = activity.activityResultRegistry.register(
            "net.xvv.dingo.qr.camera.${KEYS.incrementAndGet()}",
            ActivityResultContracts.RequestPermission(),
        ) { granted ->
            launcher?.unregister()
            launcher = null
            if (finished || destroyed) return@register
            if (granted) bindCamera() else fail(Failure.PERMISSION)
        }
        launcher?.launch(Manifest.permission.CAMERA)
    }

    private fun bindCamera() {
        val activity = activityOf(context)
        if (activity == null) {
            fail(Failure.UNAVAILABLE)
            return
        }
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            if (finished || destroyed || !active) {
                starting = false
                return@addListener
            }
            val camera = try {
                future.get()
            } catch (_: Exception) {
                fail(Failure.UNAVAILABLE)
                return@addListener
            }
            val selector = CameraSelector.DEFAULT_BACK_CAMERA
            if (!camera.hasCamera(selector)) {
                fail(Failure.UNAVAILABLE)
                return@addListener
            }
            val executor = analysisExecutor ?: Executors.newSingleThreadExecutor().also { analysisExecutor = it }
            val reader = scanner ?: BarcodeScanning.getClient(
                BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build(),
            ).also { scanner = it }
            val previewUse = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
            val analysis = ImageAnalysis.Builder()
                .setResolutionSelector(
                    ResolutionSelector.Builder()
                        .setResolutionStrategy(
                            ResolutionStrategy(Size(1280, 720), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER),
                        )
                        .build(),
                )
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(executor) { proxy -> analyze(reader, proxy) }
            try {
                camera.bindToLifecycle(activity, selector, previewUse, analysis)
            } catch (_: Exception) {
                fail(Failure.UNAVAILABLE)
                return@addListener
            }
            provider = camera
            previewCase = previewUse
            analysisCase = analysis
        }, mainExecutor)
    }

    @androidx.annotation.OptIn(markerClass = [ExperimentalGetImage::class])
    private fun analyze(reader: BarcodeScanner, proxy: ImageProxy) {
        val media = proxy.image
        if (media == null || finished) {
            proxy.close()
            return
        }
        val image = InputImage.fromMediaImage(media, proxy.imageInfo.rotationDegrees)
        reader.process(image)
            .addOnSuccessListener(mainExecutor) { codes -> handle(codes.mapNotNull { it.rawValue }) }
            .addOnCompleteListener { proxy.close() }
    }

    private fun handle(payloads: List<String>) {
        if (finished || destroyed || payloads.isEmpty()) return
        for (raw in payloads) {
            val link = QRScanner.normalizedSetupLink(raw) ?: continue
            finished = true
            release()
            root.performHapticFeedback(
                if (Build.VERSION.SDK_INT >= 30) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.CONTEXT_CLICK,
            )
            host.emit("scan", mapOf("link" to link))
            return
        }
        if (!reportedInvalid) {
            reportedInvalid = true
            host.emit("invalid", null)
        }
    }

    private fun fail(reason: Failure) {
        if (finished) return
        finished = true
        starting = false
        release()
        host.emit("error", mapOf("reason" to reason.reason))
    }

    /** Stops the camera and the reading; the session can start again unless the scan is over. */
    private fun release() {
        starting = false
        val camera = provider
        val cases = listOfNotNull(previewCase, analysisCase)
        if (camera != null && cases.isNotEmpty()) {
            try {
                camera.unbind(*cases.toTypedArray())
            } catch (_: Exception) {
                // Already unbound with the activity.
            }
        }
        analysisCase?.clearAnalyzer()
        provider = null
        previewCase = null
        analysisCase = null
    }

    private companion object {
        val KEYS = AtomicInteger()

        /** NSH's context wraps its activity (and the activity changes with a configuration change): found each time, never kept. */
        fun activityOf(start: Context): ComponentActivity? {
            var current: Context? = start
            while (current is ContextWrapper) {
                if (current is ComponentActivity) return current
                current = current.baseContext
            }
            return null
        }
    }
}

/** The square the code belongs in: a white rounded outline over the preview, about 240 dp (80% of the smaller side at most). */
private class GuideView(context: Context) : View(context) {
    private val density = context.resources.displayMetrics.density
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        color = 0xD9FFFFFF.toInt()
        strokeWidth = 2 * density
    }
    private val box = RectF()

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onDraw(canvas: Canvas) {
        val side = minOf(240 * density, minOf(width, height) * 0.8f)
        box.set(
            (width - side) / 2f,
            (height - side) / 2f,
            (width + side) / 2f,
            (height + side) / 2f,
        )
        canvas.drawRoundRect(box, 16 * density, 16 * density, paint)
    }
}
