package net.xvv.dingo.androidtest

import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import net.xvv.dingo.MainActivity
import java.util.Base64

/** Shared fixtures. Nothing here is a real service, account or key. */
internal object TestSetup {
    /**
     * A syntactically valid Ed25519 public key (32 bytes, canonical padded base64, as `checkKey` demands) of
     * fixed test bytes. It belongs to no service.
     */
    val FIXED_KEY: String = Base64.getEncoder().encodeToString(ByteArray(32) { (it * 7 + 3).toByte() })

    /**
     * The address a fixture link carries: loopback plain HTTP is the only plain HTTP the app accepts, and
     * port 9 (discard) has nothing listening, which is fine: a link only fills fields, nothing connects.
     */
    const val FIXED_URL = "http://127.0.0.1:9"

    /** A `dingo://setup` link, as the QR code and the system deliver it. */
    fun setupLink(url: String, key: String): Uri =
        Uri.parse("dingo://setup?url=${Uri.encode(url)}&key=${Uri.encode(key)}")

    /** Launches the real MainActivity (cold), with [link] as its deep link when given. */
    fun launch(link: Uri? = null): ActivityScenario<MainActivity> {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val intent = Intent(context, MainActivity::class.java)
        if (link != null) intent.setAction(Intent.ACTION_VIEW).setData(link)
        return ActivityScenario.launch(intent)
    }

    /** An instrumentation argument (`-e name value`), or null. Never log what this returns. */
    fun arg(name: String): String? =
        InstrumentationRegistry.getArguments().getString(name)?.takeIf { it.isNotBlank() }
}
