package net.xvv.dingo.vpn;

import net.xvv.dingo.vpn.IControlCallback;

/**
 * Private control channel UI process -> :vpn process. Every method checks that the caller is this
 * very app (uid) and the service is not exported, so only Dingo's own processes can use it.
 */
interface IControlService {
    /**
     * Dispatches one serialized Request (UTF-8 JSON) to Native.request in :vpn. Returns at once;
     * the reply (always exactly one) arrives on `callback` tagged with `ticket`.
     */
    oneway void request(long ticket, in byte[] payload, IControlCallback callback);

    /** Identifies this :vpn process incarnation; changes whenever the process restarted. */
    long epoch();
}
