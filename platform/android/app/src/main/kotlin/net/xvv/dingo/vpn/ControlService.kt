package net.xvv.dingo.vpn

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.util.Log
import net.xvv.dingo.Native
import java.io.IOException
import java.util.concurrent.RejectedExecutionException

/**
 * Private bound service of the :vpn process: the only door from the UI process to the single,
 * process-global OperatorManager behind Native.request.
 *
 * It holds no state of its own. It may be created and destroyed freely while the VPN runs (the
 * manager lives in the process, not in this service), and only this app's own uid can call it.
 *
 * Requests are `oneway` so no binder thread of either process is parked for the length of a
 * (possibly long) request. The blocking Native.request runs on [Workers.control], never on a
 * binder thread and never on the main thread; the reply goes back through the callback.
 */
class ControlService : Service() {
    override fun onBind(intent: Intent?): IBinder = binder

    private val binder = object : IControlService.Stub() {
        override fun request(ticket: Long, payload: ByteArray?, callback: IControlCallback?) {
            if (callback == null || !trusted()) return
            if (payload == null || payload.size > VpnLimits.MAX_REQUEST) {
                reply(ticket, Wire.error(Msg.tooLarge(null), "invalidRequest"), callback)
                return
            }
            try {
                Workers.control.execute { serve(ticket, payload, callback) }
            } catch (_: RejectedExecutionException) {
                reply(ticket, Wire.error(Msg.busy(Wire.locale(payload)), "internal"), callback)
            }
        }

        override fun epoch(): Long = if (trusted()) ProcessEpoch.value else 0L
    }

    private fun trusted(): Boolean = Binder.getCallingUid() == Process.myUid()

    private fun serve(ticket: Long, payload: ByteArray, callback: IControlCallback) {
        val out = try {
            Native.request(payload)
        } catch (t: Throwable) {
            // Class name only: the message of a failure may quote request content.
            Log.w(TAG, "Native.request failed: ${t.javaClass.simpleName}")
            Wire.error(Msg.unavailable(Wire.locale(payload)), "internal")
        }
        reply(ticket, out, callback)
    }

    private fun reply(ticket: Long, data: ByteArray, callback: IControlCallback) {
        try {
            if (data.size <= VpnLimits.INLINE_REPLY) {
                callback.onResult(ticket, data)
                return
            }
            if (data.size > VpnLimits.MAX_REPLY) {
                callback.onResult(ticket, Wire.error(Msg.tooLarge(null), "internal"))
                return
            }
            if (!replyThroughPipe(ticket, data, callback)) {
                if (data.size <= VpnLimits.MAX_INLINE_FALLBACK) {
                    callback.onResult(ticket, data)
                } else {
                    callback.onResult(ticket, Wire.error(Msg.tooLarge(null), "internal"))
                }
            }
        } catch (_: Exception) {
            // The caller went away (process death / unbind): nobody is left to read the reply.
        }
    }

    /**
     * Large reply: fill a pipe sized to hold it entirely, close the write end, hand over the read
     * end. The writer never blocks and no thread is left waiting for a slow reader.
     */
    private fun replyThroughPipe(ticket: Long, data: ByteArray, callback: IControlCallback): Boolean {
        val pipe = try {
            ParcelFileDescriptor.createPipe()
        } catch (_: IOException) {
            return false
        }
        val read = pipe[0]
        val write = pipe[1]
        try {
            if (data.size > DEFAULT_PIPE_CAPACITY) {
                // Writing more than the capacity would block until the reader drains it, and
                // Os.fcntlInt exists from API 30: older systems send the reply inline instead.
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
                    Os.fcntlInt(write.fileDescriptor, F_SETPIPE_SZ, data.size) < data.size
                ) {
                    throw IOException("pipe too small")
                }
            }
            ParcelFileDescriptor.AutoCloseOutputStream(write).use { it.write(data) }
        } catch (_: Exception) {
            runCatching { write.close() }
            runCatching { read.close() }
            return false
        }
        try {
            callback.onResultPipe(ticket, read, data.size)
        } finally {
            runCatching { read.close() }
        }
        return true
    }

    private companion object {
        const val TAG = "DingoControl"

        /** Linux default pipe capacity (16 pages). */
        const val DEFAULT_PIPE_CAPACITY = 64 * 1024

        /** `F_SETPIPE_SZ` (not exposed by OsConstants). */
        const val F_SETPIPE_SZ = 1031
    }
}
