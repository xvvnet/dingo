package net.xvv.dingo.tile

import net.xvv.dingo.vpn.Wire
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TilePolicyTest {
    private fun parse(json: String) = Wire.parse(json.toByteArray(Charsets.UTF_8))

    /** What `Native.request(status)` answers: a full snapshot with the account and whether the service is set up. */
    private fun snapshot(
        state: String = "disconnected",
        configured: Boolean = true,
        account: String? = "me@example.test",
        errorKind: String? = null,
    ) = parse(
        """{"kind":"snapshot","requestId":3,"state":"$state","snapshot":{"state":"$state","configured":$configured,""" +
            """"account":${account?.let { "\"$it\"" } ?: "null"},"errorKind":${errorKind?.let { "\"$it\"" } ?: "null"}}}""",
    )!!

    /** What `Native.status()` answers: the compact HostResponse, with no `configured` and no account. */
    private fun compact(state: String = "disconnected", errorKind: String? = null) = parse(
        """{"state":"$state","uploaded":0,"downloaded":0,"connectedAt":null,"error":null""" +
            (errorKind?.let { ""","errorKind":"$it"""" } ?: "") + "}",
    )!!

    private fun known(vararg replies: net.xvv.dingo.vpn.WireStatus?) =
        replies.fold(TileKnowledge()) { k, r -> k.with(r) }

    private fun tap(state: String, k: TileKnowledge, consent: Boolean = false) = TilePolicy.tap(state, k, consent)

    @Test
    fun theCompactStatusNeitherSaysSetUpNorSignedOutAndTheFullOneDoes() {
        val c = compact()
        assertNull(c.configured)
        assertNull(c.signedIn)
        assertEquals(true, snapshot().signedIn)
        assertEquals(false, snapshot(account = null).signedIn)
        assertEquals(false, snapshot(configured = false).configured)
        assertEquals("revoked", snapshot(errorKind = "revoked").errorKind)
    }

    @Test
    fun aTileThatKnowsNothingYetOpensTheAppInsteadOfConnectingBlind() {
        assertEquals(TileTap.OpenApp, tap("", TileKnowledge()))
        // The compact status is all the notification path has: still not proof of a set-up, signed-in account.
        assertEquals(TileTap.OpenApp, tap("disconnected", known(compact())))
    }

    @Test
    fun anUnconfiguredServiceOpensTheApp() {
        assertEquals(TileTap.OpenApp, tap("disconnected", known(snapshot(configured = false, account = null))))
        assertEquals(TilePolicy.Hint.SetUp, TilePolicy.hint(known(snapshot(configured = false, account = null))))
    }

    @Test
    fun aSignedOutAccountOpensTheAppAndSaysSoUnderTheName() {
        val k = known(snapshot(account = null))
        assertEquals(TileTap.OpenApp, tap("disconnected", k))
        assertEquals(TileTap.OpenApp, tap("error", k))
        assertEquals(TilePolicy.Hint.SignIn, TilePolicy.hint(k))
    }

    @Test
    fun signingOutAfterBeingSignedInIsNotForgottenByALaterCompactStatus() {
        val k = known(snapshot(), snapshot(account = null), compact())
        assertEquals(false, k.signedIn)
        assertEquals(TileTap.OpenApp, tap("disconnected", k))
    }

    @Test
    fun signingBackInIsSeenAtTheNextFullStatus() {
        val k = known(snapshot(account = null), snapshot())
        assertEquals(TileTap.Connect, tap("disconnected", k))
        assertNull(TilePolicy.hint(k))
    }

    @Test
    fun aSignedInSetUpAccountConnectsOnlyWithTheVpnConsent() {
        val k = known(snapshot())
        assertEquals(TileTap.Connect, tap("disconnected", k))
        assertEquals(TileTap.Connect, tap("error", known(snapshot(state = "error", errorKind = "network"))))
        // The system's VPN grant was revoked: the consent dialog belongs to the app.
        assertEquals(TileTap.OpenApp, tap("disconnected", k, consent = true))
    }

    @Test
    fun aGrantThatWasRevokedOrExpiredOpensTheAppEvenWhenTheAccountStillShows() {
        for (kind in listOf("unconfigured", "unauthorized", "revoked", "expired", "invalidRequest")) {
            val k = known(snapshot(state = "error", errorKind = kind))
            assertEquals(kind, TileTap.OpenApp, tap("error", k))
        }
        for (kind in listOf("network", "server", "engine", "cancelled", "internal", "staleSession")) {
            val k = known(snapshot(state = "error", errorKind = kind))
            assertEquals(kind, TileTap.Connect, tap("error", k))
        }
    }

    @Test
    fun aTunnelThatIsUpOrComingUpIsAlwaysTurnedOffNeverBlockedBySetupOrSignIn() {
        for (state in listOf("connected", "connecting")) {
            assertEquals(TileTap.Disconnect, tap(state, TileKnowledge()))
            assertEquals(TileTap.Disconnect, tap(state, known(snapshot(configured = false, account = null))))
            assertEquals(TileTap.Disconnect, tap(state, known(snapshot()), consent = true))
        }
        assertEquals(TileTap.OpenApp, tap("disconnecting", TileKnowledge()))
    }

    @Test
    fun aConnectThatCameBackNamingALostSignInOpensTheApp() {
        assertTrue(TilePolicy.connectNeedsApp(snapshot(state = "error", errorKind = "unauthorized")))
        assertTrue(TilePolicy.connectNeedsApp(snapshot(state = "error", errorKind = "unconfigured")))
        assertFalse(TilePolicy.connectNeedsApp(snapshot(state = "error", errorKind = "network")))
        assertFalse(TilePolicy.connectNeedsApp(snapshot(state = "connected")))
        assertFalse(TilePolicy.connectNeedsApp(null))
    }

    @Test
    fun settlingTakesTheStateFromTheCompactStatusAndTheWhyFromTheReply() {
        val settled = TilePolicy.settle(compact(state = "error"), snapshot(state = "error", account = "a@example.test", errorKind = "revoked"))!!
        assertEquals("error", settled.state)
        assertEquals("revoked", settled.errorKind)
        assertEquals(true, settled.configured)
        assertEquals(true, settled.signedIn)
        assertEquals("connected", TilePolicy.settle(compact(state = "connected"), null)!!.state)
        assertEquals("error", TilePolicy.settle(null, snapshot(state = "error"))!!.state)
        assertNull(TilePolicy.settle(null, null))
    }

    @Test
    fun aMissingReplyKeepsWhatWasKnownButDropsAStaleErrorKind() {
        val k = known(snapshot(state = "error", errorKind = "revoked")).with(null)
        assertEquals("revoked", k.errorKind)
        assertNull(k.with(snapshot()).errorKind)
        assertNull(k.with(compact()).errorKind)
    }
}
