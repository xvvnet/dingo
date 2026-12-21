package net.xvv.dingo.androidtest

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.Looper
import android.text.method.PasswordTransformationMethod
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry

/**
 * Reads the real NSH 0.10.0 view tree of the running activity, without UiAutomator and without any mock.
 *
 * NSH's Java host (`A11y.java`) puts each node's `testID` on its Android view as
 * `AccessibilityNodeInfo.viewIdResourceName`, the bare string, with no package or `:id/` prefix. A view's
 * `createAccessibilityNodeInfo()` runs that delegate in-process on the main thread, so no accessibility service
 * is needed. Text inputs (`InputBox`) hold an `EditText` child, whose text is the field's value.
 *
 * Nothing here logs a field's text: failures name only the testID or the condition that was waited on.
 */
internal object NshProbe {
    const val NSH_VIEW_CLASS = "com.longbridge.nsh.NshView"

    /** One node that has a testID. [text] is a field's value or a text node's text; keep it out of logs. */
    class Node(
        val testId: String,
        val text: String?,
        val shown: Boolean,
        val enabled: Boolean,
        val masked: Boolean,
        val isInput: Boolean,
    )

    class Tree(val hasNshView: Boolean, val nodes: Map<String, Node>) {
        operator fun get(testId: String): Node? = nodes[testId]
        fun shows(testId: String): Boolean = nodes[testId]?.shown == true
    }

    /** The tree as it is now. Must not run on the main thread: it blocks on the main thread once. */
    fun <A : Activity> read(scenario: ActivityScenario<A>): Tree {
        check(Looper.myLooper() != Looper.getMainLooper()) { "read from the test thread, not the main thread" }
        var out: Tree? = null
        var failure: Throwable? = null
        try {
            scenario.onActivity { activity ->
                try {
                    out = walk(activity.window.decorView)
                } catch (t: Throwable) {
                    failure = t
                }
            }
        } catch (t: Throwable) {
            // The activity is between destroyed and recreated: nothing to read yet, the caller polls again.
            return Tree(false, emptyMap())
        }
        failure?.let { throw it }
        return out ?: Tree(false, emptyMap())
    }

    private fun walk(root: View): Tree {
        val nodes = LinkedHashMap<String, Node>()
        var nsh = false
        fun visit(v: View) {
            if (v.javaClass.name == NSH_VIEW_CLASS) nsh = true
            val info = v.createAccessibilityNodeInfo()
            val id = info.viewIdResourceName
            if (id != null && id !in nodes) {
                val edit = firstEditText(v)
                val text = edit?.text?.toString() ?: info.text?.toString() ?: info.contentDescription?.toString()
                val masked = edit?.transformationMethod is PasswordTransformationMethod
                nodes[id] = Node(
                    testId = id,
                    text = text,
                    shown = v.isShown && v.width > 0 && v.height > 0,
                    enabled = info.isEnabled,
                    masked = masked,
                    isInput = edit != null,
                )
            }
            if (Build.VERSION.SDK_INT < 33) {
                @Suppress("DEPRECATION")
                info.recycle()
            }
            if (v is ViewGroup) for (i in 0 until v.childCount) visit(v.getChildAt(i))
        }
        visit(root)
        return Tree(nsh, nodes)
    }

    private fun firstEditText(v: View): EditText? {
        if (v is EditText) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) firstEditText(v.getChildAt(i))?.let { return it }
        return null
    }

    /**
     * Polls [probe] on the calling thread until it returns non-null, at most [timeoutMs]. The failure message
     * carries only [what], never a value the probe saw.
     */
    fun <T : Any> await(what: String, timeoutMs: Long = 60_000, stepMs: Long = 150, probe: () -> T?): T {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (true) {
            try {
                probe()?.let { return it }
            } catch (_: Exception) {
                // A probe that throws is not ready yet (a service still binding, an activity recreating).
            }
            if (System.nanoTime() >= deadline) throw AssertionError("timed out after ${timeoutMs}ms waiting for: $what")
            Thread.sleep(stepMs)
        }
    }

    /** Waits for [testId] to be shown and returns it. */
    fun <A : Activity> awaitShown(scenario: ActivityScenario<A>, testId: String, timeoutMs: Long = 60_000): Node =
        await("view with testID '$testId' shown", timeoutMs) { read(scenario)[testId]?.takeIf { it.shown } }

    /** Waits for the real NshView to be mounted and the first screen to have settled on the login page. */
    fun <A : Activity> awaitLogin(scenario: ActivityScenario<A>, timeoutMs: Long = 90_000): Tree {
        val tree = await("NshView mounted and the login page (or the tabs) shown", timeoutMs) {
            read(scenario).takeIf { it.hasNshView && (it.shows("mobile-login") || it.shows("tab-bar")) }
        }
        check(!tree.shows("tab-bar")) {
            "the emulator is not clean: the app shows a signed-in screen, and these tests never touch a real account"
        }
        return tree
    }

    /** Whether this app's `:vpn` process is running (the Binder status goes there, not to the UI process). */
    fun vpnProcessPid(): Int? {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val name = context.packageName + ":vpn"
        return am.runningAppProcesses?.firstOrNull { it.processName == name }?.pid
    }
}
