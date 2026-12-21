package net.xvv.dingo.androidtest

import androidx.test.ext.junit.runners.AndroidJUnit4
import net.xvv.dingo.androidtest.NshProbe.await
import net.xvv.dingo.androidtest.NshProbe.awaitLogin
import net.xvv.dingo.androidtest.NshProbe.awaitShown
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Optional: a self-hosted test service on the host machine, reached as 127.0.0.1 through `adb reverse`.
 * Skipped (not failed) unless these instrumentation arguments are given:
 *
 *   -e dingoLoopbackPort <port>      the service's port on this device's 127.0.0.1 (after adb reverse)
 *   -e dingoLoopbackKey  <base64>    that service's Ed25519 public key, 44-char canonical base64
 *
 * The key is public, but port and key are still never written to logs or assertion messages. The test never
 * types an email or password and never taps submit: it proves the address is reachable and that a setup link
 * carrying it is accepted into the login fields. No account, no real VPN, no tunnel.
 */
@RunWith(AndroidJUnit4::class)
class LoopbackSetupTest {
    private val port: Int? = TestSetup.arg("dingoLoopbackPort")?.toIntOrNull()?.takeIf { it in 1..65535 }
    private val key: String? = TestSetup.arg("dingoLoopbackKey")

    private fun requireParams() {
        assumeTrue("dingoLoopbackPort and dingoLoopbackKey not given: loopback tests skipped", port != null && key != null)
    }

    @Test
    fun loopbackServiceIsReachable() {
        requireParams()
        await("the loopback service accepting a TCP connection (is adb reverse set up?)", timeoutMs = 10_000) {
            Socket().use {
                it.connect(InetSocketAddress("127.0.0.1", port!!), 2_000)
                true
            }
        }
    }

    @Test
    fun loopbackSetupLinkIsAcceptedIntoTheLoginFields() {
        requireParams()
        val url = "http://127.0.0.1:$port"
        TestSetup.launch(TestSetup.setupLink(url, key!!)).use { scenario ->
            awaitLogin(scenario)
            val shown = awaitShown(scenario, "login-key")
            assertTrue("the pinned key is the one given", key == shown.text)
            val tree = NshProbe.read(scenario)
            assertTrue("the address is the loopback one given", url == tree["login-server"]!!.text)
            assertFalse("the link was accepted", tree.shows("login-error"))
            assertTrue("credentials are left empty for the user", tree["login-email"]!!.text.orEmpty().isEmpty())
            assertTrue(tree["login-password"]!!.text.orEmpty().isEmpty())
        }
    }
}
