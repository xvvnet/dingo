package net.xvv.dingo.components

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.Size
import android.view.View
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LiveData
import androidx.lifecycle.Observer
import java.util.concurrent.Executor

/** A binding owns exactly its two CameraX use cases. A late provider or frame belongs to that binding alone. */
internal class QRCamera(
    private val activity: ComponentActivity,
    private val worker: Executor,
    private val decoder: QRDecoder,
) {
    private val main = ContextCompat.getMainExecutor(activity)
    private val preview = PreviewView(activity).apply {
        // A texture can be clipped and moved with the surrounding NSH dialog.
        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        scaleType = PreviewView.ScaleType.FILL_CENTER
    }
    val view = FrameLayout(activity).apply {
        addView(preview)
        addView(GuideView(activity))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        visibility = View.INVISIBLE
    }
    private var binding: Binding? = null

    fun start(onReady: () -> Unit, onFailure: () -> Unit, onCodes: (List<String>) -> Unit) {
        if (binding != null) return
        val attempt = Binding(onFailure, onCodes)
        binding = attempt
        try {
            val future = ProcessCameraProvider.getInstance(activity)
            future.addListener({
                if (binding !== attempt) return@addListener
                try {
                    attempt.bind(future.get())
                } catch (_: Exception) {
                    attempt.fail()
                    return@addListener
                }
                if (binding === attempt) {
                    view.visibility = View.VISIBLE
                    onReady()
                }
            }, main)
        } catch (_: Exception) {
            attempt.fail()
        }
    }

    fun stop() {
        val previous = binding ?: return
        binding = null
        view.visibility = View.INVISIBLE
        previous.release()
    }

    private inner class Binding(
        private val onFailure: () -> Unit,
        private val onCodes: (List<String>) -> Unit,
    ) {
        private var provider: ProcessCameraProvider? = null
        private var state: LiveData<CameraState>? = null
        private val observer = Observer<CameraState> { if (it.error != null) fail() }
        private val display = Preview.Builder().build()
        private val analysis = ImageAnalysis.Builder()
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(Size(1280, 720), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER),
                    )
                    .build(),
            )
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()

        fun bind(camera: ProcessCameraProvider) {
            val selector = if (camera.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
                CameraSelector.DEFAULT_BACK_CAMERA
            } else {
                CameraSelector.DEFAULT_FRONT_CAMERA
            }
            provider = camera
            display.surfaceProvider = preview.surfaceProvider
            analysis.setAnalyzer(worker, ::analyze)
            val bound = camera.bindToLifecycle(activity, selector, display, analysis)
            state = bound.cameraInfo.cameraState
            state?.observe(activity, observer)
        }

        private fun analyze(image: ImageProxy) {
            val payloads = try {
                val y = image.planes[0]
                decoder.frame(y.buffer, image.width, image.height, y.rowStride)
            } catch (_: Exception) {
                main.execute { fail() }
                return
            } finally {
                image.close()
            }
            if (payloads.isNotEmpty()) {
                main.execute {
                    if (binding === this) onCodes(payloads)
                }
            }
        }

        fun fail() {
            if (binding !== this) return
            stop()
            onFailure()
        }

        fun release() {
            state?.removeObserver(observer)
            analysis.clearAnalyzer()
            try {
                provider?.unbind(display, analysis)
            } catch (_: Exception) {
                // The activity may have already released its camera.
            }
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
