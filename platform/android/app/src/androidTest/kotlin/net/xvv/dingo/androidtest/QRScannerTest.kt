package net.xvv.dingo.androidtest

import android.os.Build
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inspector.WindowInspector
import androidx.camera.view.PreviewView
import androidx.core.view.allViews
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Check the actual host capability and native factory, which headless tests supply themselves. */
@RunWith(AndroidJUnit4::class)
class QRScannerTest {
    @Test
    fun loginOpensTheRegisteredScannerAndOffersPhotosBeforeCameraPermission() {
        TestSetup.launch().use { scenario ->
            NshProbe.awaitLogin(scenario)
            scenario.onActivity { activity ->
                val scan = activity.window.decorView.control("login-scan")
                assertTrue(scan?.performAccessibilityAction(AccessibilityNodeInfo.ACTION_CLICK, null) == true)
            }

            // NSH presents the scanner in a separate full-screen Dialog window.
            NshProbe.await("native scanner with an accessible photo picker") {
                var mounted = false
                scenario.onActivity {
                    mounted = WindowInspector.getGlobalWindowViews().any { root ->
                        root.allViews.any { it is PreviewView } && root.control("scan-photo")?.isShown == true
                    }
                }
                mounted.takeIf { it }
            }
            scenario.onActivity {
                val cancel = WindowInspector.getGlobalWindowViews().firstNotNullOf { it.control("scan-cancel") }
                assertTrue(cancel.performAccessibilityAction(AccessibilityNodeInfo.ACTION_CLICK, null))
            }
            NshProbe.await("scanner removed after cancelling") {
                var dismissed = false
                scenario.onActivity {
                    dismissed = WindowInspector.getGlobalWindowViews().none { root -> root.allViews.any { it is PreviewView } }
                }
                dismissed.takeIf { it }
            }
            assertFalse(NshProbe.read(scenario).shows("login-error"))
        }
    }

    private fun View.control(testId: String): View? = allViews.firstOrNull { view ->
        val info = view.createAccessibilityNodeInfo()
        val matches = info.viewIdResourceName == testId
        if (Build.VERSION.SDK_INT < 33) {
            @Suppress("DEPRECATION")
            info.recycle()
        }
        matches
    }
}
