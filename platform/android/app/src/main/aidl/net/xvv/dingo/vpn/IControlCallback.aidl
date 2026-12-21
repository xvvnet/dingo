package net.xvv.dingo.vpn;

import android.os.ParcelFileDescriptor;

/**
 * Reply channel owned by the UI process. Both methods are oneway so the :vpn process never blocks
 * on a slow client and no binder thread of either process is parked for the length of a request.
 */
oneway interface IControlCallback {
    /** Small reply (at most VpnLimits.INLINE_REPLY bytes), carried in the transaction. */
    void onResult(long ticket, in byte[] data);

    /**
     * Large reply: `length` bytes of UTF-8 JSON stream through `pipe` (read end). Keeps big status
     * snapshots out of the 1 MiB per-process binder transaction buffer.
     */
    void onResultPipe(long ticket, in ParcelFileDescriptor pipe, int length);
}
