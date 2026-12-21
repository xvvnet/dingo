package net.xvv.dingo.androidtest

import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import net.xvv.dingo.androidtest.NshProbe.await
import net.xvv.dingo.androidtest.NshProbe.awaitLogin
import net.xvv.dingo.androidtest.NshProbe.awaitShown
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest
import java.util.Base64

/**
 * The real MainActivity with the real NshView, the real Rust library and the real bundled app, on a clean debug
 * emulator. Every wait is bounded and names its condition only. Nothing is mocked and nothing signs in: the
 * login page is only read, and a setup link only fills its fields.
 */
@RunWith(AndroidJUnit4::class)
class MainActivityNshTest {
    /** Every control `Login.tsx` and `ServiceFields.tsx` give a testID, and which of them are inputs. */
    private val loginInputs = listOf("login-server", "login-email", "login-password")
    private val loginControls = listOf(
        "login-scan", "login-key-toggle", "login-submit", "login-privacy-link",
    )

    @Test
    fun firstMountShowsTheLoginPageWithItsControls() {
        TestSetup.launch().use { scenario ->
            val tree = awaitLogin(scenario)
            assertTrue("NshView is mounted", tree.hasNshView)
            for (id in loginInputs) {
                val node = tree[id]
                assertNotNull("input '$id' exists", node)
                assertTrue("'$id' is a text input", node!!.isInput)
                assertTrue("'$id' is shown", node.shown)
                assertTrue("'$id' is enabled", node.enabled)
            }
            for (id in loginControls) {
                assertTrue("control '$id' is shown", tree.shows(id))
            }
            // A clean start has typed nothing, and the password field is masked.
            assertEquals("", tree["login-email"]!!.text.orEmpty())
            assertEquals("", tree["login-password"]!!.text.orEmpty())
            assertTrue("the password field is masked", tree["login-password"]!!.masked)
            assertFalse("no error banner on a first view", tree.shows("login-error"))
            // The key field stays hidden until asked for.
            assertFalse("the key field is hidden by default", tree.shows("login-key"))
        }
    }

    @Test
    fun setupLinkFillsTheServiceFieldsAndPinsTheKey() {
        val link = TestSetup.setupLink(TestSetup.FIXED_URL, TestSetup.FIXED_KEY)
        TestSetup.launch(link).use { scenario ->
            awaitLogin(scenario)
            val key = awaitShown(scenario, "login-key")
            assertEquals("the pinned key is shown", TestSetup.FIXED_KEY, key.text)
            val tree = NshProbe.read(scenario)
            assertEquals(
                "the address is the link's, without a scheme change (plain loopback http is kept)",
                TestSetup.FIXED_URL,
                tree["login-server"]!!.text,
            )
            val pinned = await("the pinned key's fingerprint is shown") {
                NshProbe.read(scenario)["login-pinned"]?.text?.takeIf { it.isNotBlank() }
            }
            assertTrue("the fingerprint is the SHA-256 of the key", pinned.contains(fingerprint(TestSetup.FIXED_KEY)))
            // Filling fields never sends anything or signs in.
            assertFalse("no error banner after a good link", NshProbe.read(scenario).shows("login-error"))
            assertEquals("", NshProbe.read(scenario)["login-email"]!!.text.orEmpty())
        }
    }

    @Test
    fun warmLinkUpdatesTheExistingLoginForm() {
        TestSetup.launch().use { scenario ->
            awaitLogin(scenario)
            val link = TestSetup.setupLink(TestSetup.FIXED_URL, TestSetup.FIXED_KEY)
            scenario.onActivity { activity ->
                activity.startActivity(Intent(activity, activity.javaClass).apply {
                    action = Intent.ACTION_VIEW
                    data = link
                    addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                })
            }
            await("warm link delivered to existing activity") {
                NshProbe.read(scenario).takeIf {
                    it["login-server"]?.text == TestSetup.FIXED_URL &&
                        it["login-key"]?.text == TestSetup.FIXED_KEY && !it.shows("login-error")
                }
            }
        }
    }

    @Test
    fun badSetupLinkLeavesTheFieldsAloneAndExplainsWhy() {
        // A key that is not 32 bytes of canonical base64.
        val link = TestSetup.setupLink(TestSetup.FIXED_URL, "not-a-key")
        TestSetup.launch(link).use { scenario ->
            awaitLogin(scenario)
            awaitShown(scenario, "login-error")
            val tree = NshProbe.read(scenario)
            assertEquals("", tree["login-server"]!!.text.orEmpty())
            assertFalse("a refused link shows no key field", tree.shows("login-key"))
        }
    }

    @Test
    fun recreatedActivityShowsTheLoginPageAgain() {
        val link = TestSetup.setupLink(TestSetup.FIXED_URL, TestSetup.FIXED_KEY)
        TestSetup.launch(link).use { scenario ->
            awaitLogin(scenario)
            awaitShown(scenario, "login-key")
            scenario.recreate()
            // The view may be kept or built again; either way the page is back and usable.
            val tree = awaitLogin(scenario)
            assertTrue(tree.hasNshView)
            for (id in loginInputs + loginControls) assertTrue("'$id' is shown after recreation", tree.shows(id))
            assertTrue("the submit button is enabled", tree["login-submit"]!!.enabled)
        }
    }

    @Test
    fun relaunchAfterCloseMountsAgain() {
        TestSetup.launch().use { awaitLogin(it) }
        TestSetup.launch().use { scenario ->
            val tree = awaitLogin(scenario)
            assertTrue(tree.shows("login-submit"))
        }
    }

    private fun fingerprint(key: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(Base64.getDecoder().decode(key))
        return digest.take(8).joinToString("") { "%02X".format(it) }.chunked(4).joinToString(" ")
    }
}
