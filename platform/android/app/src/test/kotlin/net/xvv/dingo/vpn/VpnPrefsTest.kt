package net.xvv.dingo.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnPrefsTest {
    @Test
    fun failedRevokeClearsStickyRestart() {
        var wantConnected = true
        assertThrows(UnsatisfiedLinkError::class.java) {
            VpnPrefs.revoke(1L, { 1L }, { throw UnsatisfiedLinkError() }) { wantConnected = false }
        }
        assertFalse(wantConnected)
    }

    @Test
    fun reconnectDuringFailedRevokeKeepsStickyRestart() {
        var generation = 1L
        var wantConnected = true
        assertThrows(UnsatisfiedLinkError::class.java) {
            VpnPrefs.revoke(generation, { generation }, {
                generation++
                throw UnsatisfiedLinkError()
            }) { wantConnected = false }
        }
        assertTrue(wantConnected)
    }
}
