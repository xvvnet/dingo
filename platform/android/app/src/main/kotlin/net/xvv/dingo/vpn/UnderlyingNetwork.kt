package net.xvv.dingo.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.HandlerThread
import android.util.Log

/**
 * Tracks the physical (non-VPN) network the tunnel's own traffic leaves through, keeps the VPN's
 * declared underlying network current (so the system shows the right connectivity / metered
 * state and apps see the real link) and tells the runtime when it changed.
 *
 * The app is excluded from its own VPN (Builder.addDisallowedApplication), so the default network
 * *for this uid* is always the physical one; networks with TRANSPORT_VPN are ignored regardless, as
 * a guard against ever declaring the VPN as its own underlying network.
 */
internal class UnderlyingNetwork(
    context: Context,
    private val apply: (Array<Network>?) -> Unit,
) {
    private data class Signature(
        val network: Long,
        val dns: List<String>,
        val addresses: List<String>,
        val transports: Int,
    )

    private val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private var thread: HandlerThread? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var last: Signature? = null

    @Volatile private var dns: List<String> = emptyList()

    /** DNS servers (IP literals) of the current underlying network. */
    fun dns(): List<String> = dns

    /** The best usable physical network right now, or null when offline. */
    @Suppress("DEPRECATION") // allNetworks: only a fallback when the uid's active network is not physical
    fun best(): Network? {
        val active = runCatching { cm.activeNetwork }.getOrNull()
        if (active != null && usable(active)) return active
        return runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
            .filter { usable(it) }
            .minByOrNull { rank(it) }
    }

    @Synchronized
    fun start() {
        if (callback != null) return
        val t = HandlerThread("dingo-vpn-network").also { it.start() }
        val handler = Handler(t.looper)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = evaluate()
            override fun onLost(network: Network) = evaluate()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) = evaluate()
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = evaluate()
        }
        try {
            cm.registerDefaultNetworkCallback(cb, handler)
        } catch (e: Exception) {
            // SecurityException / TooManyRequestsException: keep running without live updates.
            Log.w(TAG, "network callback unavailable: ${e.javaClass.simpleName}")
            t.quitSafely()
            return
        }
        thread = t
        callback = cb
        // Baseline without announcing it: the runtime just learned this network by establishing.
        last = signature(best())
        dns = last?.dns ?: emptyList()
    }

    @Synchronized
    fun stop() {
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        thread?.quitSafely()
        thread = null
        last = null
        dns = emptyList()
    }

    @Synchronized
    private fun evaluate() {
        if (callback == null) return
        val network = best()
        val now = signature(network)
        val before = last
        if (now == before) return
        last = now
        dns = now.dns
        try {
            // null/empty distinction: offline means "no underlying network", not "system default".
            apply(if (network == null) emptyArray() else arrayOf(network))
        } catch (t: Throwable) {
            Log.w(TAG, "setUnderlyingNetworks failed: ${t.javaClass.simpleName}")
        }
        NetworkPump.poke()
    }

    private fun usable(network: Network): Boolean {
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    /** Lower is better: validated first, then ethernet > wifi > cellular > other. */
    private fun rank(network: Network): Int {
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return Int.MAX_VALUE
        val validated = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 0 else 10
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 0
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
            else -> 3
        }
        return validated + transport
    }

    private fun signature(network: Network?): Signature {
        if (network == null) return Signature(0, emptyList(), emptyList(), 0)
        val props = runCatching { cm.getLinkProperties(network) }.getOrNull()
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        var transports = 0
        for (t in intArrayOf(
            NetworkCapabilities.TRANSPORT_CELLULAR,
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_ETHERNET,
            NetworkCapabilities.TRANSPORT_BLUETOOTH,
        )) {
            if (caps?.hasTransport(t) == true) transports = transports or (1 shl t)
        }
        return Signature(
            network = network.networkHandle,
            dns = props?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList(),
            addresses = props?.linkAddresses?.mapNotNull { it.address.hostAddress }?.sorted() ?: emptyList(),
            transports = transports,
        )
    }

    private companion object {
        const val TAG = "DingoVpnNetwork"
    }
}
