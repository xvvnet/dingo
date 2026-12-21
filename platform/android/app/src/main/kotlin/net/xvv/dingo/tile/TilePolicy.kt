package net.xvv.dingo.tile

import net.xvv.dingo.vpn.WireStatus

/** What a tap on the tile does. */
internal enum class TileTap {
    /** The tunnel is up or coming up: turn it off. Always allowed, signed in or not. */
    Disconnect,

    /** Something only the app can do comes first: set up the service, sign in, or give the VPN consent. */
    OpenApp,

    /** Everything a connect needs exists. */
    Connect,
}

/** What the tile has learned about the account. Fields stay unknown (`null`) until a reply names them. */
internal data class TileKnowledge(
    val configured: Boolean? = null,
    val signedIn: Boolean? = null,
    val errorKind: String? = null,
) {
    /** Takes in a reply: what it names replaces what was known, what it leaves out keeps the older answer. */
    fun with(status: WireStatus?): TileKnowledge = if (status == null) this else TileKnowledge(
        configured = status.configured ?: configured,
        signedIn = status.signedIn ?: signedIn,
        errorKind = status.errorKind,
    )
}

/**
 * The tile's decisions, without Android: the same answers the app would give (no service or no sign-in sends the user
 * to the app, never into a connect that can only fail). Only a full status snapshot knows `configured` and the
 * account; the compact HostResponse the notification uses has neither, so a missing answer is never read as "set up
 * and signed in" and never as "signed out" either.
 */
internal object TilePolicy {
    /** A failure no retry from the tile undoes: the service, the sign-in or the device's grant is gone. */
    private val NEEDS_APP = setOf("unconfigured", "unauthorized", "revoked", "expired", "invalidRequest")

    fun tap(state: String, known: TileKnowledge, needsVpnConsent: Boolean): TileTap = when {
        state == "connected" || state == "connecting" -> TileTap.Disconnect
        known.configured != true -> TileTap.OpenApp
        known.signedIn != true -> TileTap.OpenApp
        known.errorKind in NEEDS_APP -> TileTap.OpenApp
        needsVpnConsent -> TileTap.OpenApp
        else -> TileTap.Connect
    }

    /** A connect that just came back: the reply says the app must take over. */
    fun connectNeedsApp(reply: WireStatus?): Boolean = reply?.errorKind in NEEDS_APP

    /**
     * The state after a connect or disconnect: the compact status says where the tunnel is, the request's own reply
     * says why it failed (which the compact one may not name). Either may be missing.
     */
    fun settle(status: WireStatus?, reply: WireStatus?): WireStatus? =
        if (status == null) reply else status.copy(
            configured = status.configured ?: reply?.configured,
            signedIn = status.signedIn ?: reply?.signedIn,
            errorKind = status.errorKind ?: reply?.errorKind,
        )

    /** The tile's own word under its name when a tap opens the app. */
    fun hint(known: TileKnowledge): Hint? = when {
        known.configured == false -> Hint.SetUp
        known.signedIn == false || known.errorKind in NEEDS_APP -> Hint.SignIn
        else -> null
    }

    enum class Hint { SetUp, SignIn }
}
