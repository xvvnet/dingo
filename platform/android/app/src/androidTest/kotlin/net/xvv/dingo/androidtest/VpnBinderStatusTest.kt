package net.xvv.dingo.androidtest

import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.xvv.dingo.androidtest.NshProbe.await
import net.xvv.dingo.androidtest.NshProbe.awaitLogin
import net.xvv.dingo.update.AndroidApkPackageInspector
import net.xvv.dingo.vpn.VpnClient
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Exercise the Native Module wire format through the private control service. */
@RunWith(AndroidJUnit4::class)
class VpnBinderStatusTest {
    private fun request(action: String): JSONObject {
        val payload = JSONObject().put("action", action).toString().toByteArray()
        return JSONObject(VpnClient.request(payload).decodeToString())
    }

    private fun status(): Long {
        val reply = request("status")
        assertEquals("snapshot", reply.getString("kind"))
        val snapshot = reply.getJSONObject("snapshot")
        assertEquals("disconnected", snapshot.getString("state"))
        val id = snapshot.getLong("requestId")
        assertTrue("native assigned a request id", id > 0)
        return id
    }

    @Test
    fun productInfoMatchesTheInstalledPackageUsedForUpdates() {
        TestSetup.launch().use { scenario ->
            awaitLogin(scenario)
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            val installed = AndroidApkPackageInspector(context).inspectInstalledApp()
            val reply = request("productInfo")
            assertEquals("productInfo", reply.getString("kind"))
            assertEquals(installed.versionName, reply.getString("version"))
            assertEquals(installed.versionCode.toString(), reply.getString("build"))
        }
    }

    @Test
    fun consecutiveStatusCallsHaveIncreasingRequestIds() {
        TestSetup.launch().use { scenario ->
            awaitLogin(scenario)
            val first = status()
            assertTrue(status() > first)
        }
    }

    @Test
    fun statusKeepsWorkingInTheSeparateVpnProcessAcrossActivityRecreation() {
        TestSetup.launch().use { scenario ->
            awaitLogin(scenario)
            status()
            val before = await(":vpn pid before recreation") { NshProbe.vpnProcessPid() }
            assertNotEquals(Process.myPid(), before)
            scenario.recreate()
            awaitLogin(scenario)
            status()
            assertEquals("recreating the UI preserves :vpn", before, NshProbe.vpnProcessPid())
        }
    }

    @Test
    fun malformedPayloadGetsAnErrorResponseNotACrash() {
        TestSetup.launch().use { scenario ->
            awaitLogin(scenario)
            status()
            val before = await(":vpn pid before malformed request") { NshProbe.vpnProcessPid() }
            val reply = request("no-such-action")
            assertEquals("error", reply.getString("kind"))
            assertTrue(reply.getString("error").isNotBlank())
            status()
            assertEquals("service survived malformed input", before, NshProbe.vpnProcessPid())
        }
    }
}
