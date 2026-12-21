package net.xvv.dingo.update

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Cancellation token shared between `ApkUpdates.request("cancel", ...)` and an active HTTP fetch.
 */
class UpdateCancellationToken {
    private val cancelled = AtomicBoolean(false)
    private val activeConnection = AtomicReference<HttpURLConnection?>(null)

    fun isCancelled(): Boolean = cancelled.get()

    fun throwIfCancelled() {
        if (cancelled.get()) throw UpdateCancelledException()
    }

    fun attachConnection(connection: HttpURLConnection?) {
        activeConnection.set(connection)
        if (cancelled.get()) {
            disconnectQuietly(connection)
        }
    }

    fun cancel() {
        cancelled.set(true)
        disconnectQuietly(activeConnection.getAndSet(null))
    }

    private fun disconnectQuietly(connection: HttpURLConnection?) {
        try {
            connection?.disconnect()
        } catch (_: Exception) {
        }
    }
}

/**
 * Transport interface used by [UpdateEngine] to fetch manifests, signatures, and APK streams.
 */
interface UpdateHttpTransport {
    fun getBytes(
        url: String,
        policy: UpdateSourcePolicy,
        maxBytes: Long,
        cancellation: UpdateCancellationToken,
    ): ByteArray

    fun downloadToStream(
        url: String,
        policy: UpdateSourcePolicy,
        maxBytes: Long,
        output: OutputStream,
        cancellation: UpdateCancellationToken,
        onProgress: (received: Long, total: Long?) -> Unit,
    ): Long
}

/**
 * `HttpURLConnection`-based transport enforcing [UpdateSourcePolicy] on every hop:
 * - Disables automatic redirects and validates every 301/302/303/307/308 `Location` hop against
 *   `policy.isRedirectAllowed(current, next)`.
 * - Requests raw identity bytes (`Accept-Encoding: identity`), no caches, no cookies/credentials.
 * - Enforces strict connect/read timeouts and hard byte ceilings so a misbehaving server cannot
 *   exhaust memory or storage.
 * - Supports cooperative + immediate socket disconnect cancellation via [UpdateCancellationToken].
 */
class HttpUrlConnectionUpdateTransport(
    private val userAgent: String,
    private val connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    private val metadataReadTimeoutMs: Int = METADATA_READ_TIMEOUT_MS,
    private val downloadReadTimeoutMs: Int = DOWNLOAD_READ_TIMEOUT_MS,
) : UpdateHttpTransport {

    override fun getBytes(
        url: String,
        policy: UpdateSourcePolicy,
        maxBytes: Long,
        cancellation: UpdateCancellationToken,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        executeGet(
            initialUrl = url,
            policy = policy,
            maxBytes = maxBytes,
            readTimeoutMs = metadataReadTimeoutMs,
            cancellation = cancellation,
        ) { chunk, len, _, _ ->
            out.write(chunk, 0, len)
        }
        return out.toByteArray()
    }

    override fun downloadToStream(
        url: String,
        policy: UpdateSourcePolicy,
        maxBytes: Long,
        output: OutputStream,
        cancellation: UpdateCancellationToken,
        onProgress: (received: Long, total: Long?) -> Unit,
    ): Long {
        return executeGet(
            initialUrl = url,
            policy = policy,
            maxBytes = maxBytes,
            readTimeoutMs = downloadReadTimeoutMs,
            cancellation = cancellation,
        ) { chunk, len, received, total ->
            output.write(chunk, 0, len)
            onProgress(received, total)
        }
    }

    private fun executeGet(
        initialUrl: String,
        policy: UpdateSourcePolicy,
        maxBytes: Long,
        readTimeoutMs: Int,
        cancellation: UpdateCancellationToken,
        onChunk: (buf: ByteArray, len: Int, received: Long, total: Long?) -> Unit,
    ): Long {
        var currentUri = try {
            URI(initialUrl)
        } catch (e: Exception) {
            throw UpdateException("Invalid update URL.", e)
        }

        for (hop in 0..MAX_REDIRECTS) {
            cancellation.throwIfCancelled()
            val conn = openConnection(currentUri, readTimeoutMs)
            cancellation.attachConnection(conn)
            try {
                val status = try {
                    conn.responseCode
                } catch (e: IOException) {
                    cancellation.throwIfCancelled()
                    throw UpdateException(
                        "Failed connecting to ${currentUri.host ?: "update server"}: ${e.message ?: "network error"}",
                        e,
                    )
                }

                if (status in REDIRECT_STATUSES) {
                    val location = conn.getHeaderField("Location")?.trim()
                        ?: throw UpdateException("Update server sent redirect (HTTP $status) without Location.")
                    val nextUri = try {
                        currentUri.resolve(location)
                    } catch (e: Exception) {
                        throw UpdateException("Update server sent an invalid redirect URL.", e)
                    }
                    if (!policy.isRedirectAllowed(currentUri, nextUri)) {
                        throw UpdateException(
                            "Refusing an update redirect to ${nextUri.host ?: "another host"}.",
                        )
                    }
                    currentUri = nextUri
                    continue
                }

                if (status != HttpURLConnection.HTTP_OK) {
                    throw UpdateException("Update server returned HTTP $status.")
                }

                val contentLength = conn.contentLengthLong.takeIf { it >= 0L }
                if (contentLength != null && contentLength > maxBytes) {
                    throw UpdateException(
                        "Update response exceeds maximum allowed size ($maxBytes bytes).",
                    )
                }

                val buffer = ByteArray(STREAM_BUFFER_BYTES)
                var received = 0L
                try {
                    conn.inputStream.use { input ->
                        while (true) {
                            cancellation.throwIfCancelled()
                            val n = input.read(buffer)
                            if (n <= 0) break
                            received += n.toLong()
                            if (received > maxBytes) {
                                throw UpdateException(
                                    "Update payload exceeds maximum allowed size ($maxBytes bytes).",
                                )
                            }
                            onChunk(buffer, n, received, contentLength)
                        }
                    }
                } catch (e: UpdateCancelledException) {
                    throw e
                } catch (e: UpdateException) {
                    throw e
                } catch (e: IOException) {
                    cancellation.throwIfCancelled()
                    throw UpdateException(
                        "Failed reading update data: ${e.message ?: "I/O error"}",
                        e,
                    )
                }
                return received
            } finally {
                cancellation.attachConnection(null)
                try {
                    conn.disconnect()
                } catch (_: Exception) {
                }
            }
        }
        throw UpdateException("Update download encountered too many redirects.")
    }

    private fun openConnection(uri: URI, readTimeoutMs: Int): HttpURLConnection {
        val url = try {
            URL(uri.toASCIIString())
        } catch (e: Exception) {
            throw UpdateException("Invalid update URL.", e)
        }
        val conn = (url.openConnection() as? HttpURLConnection)
            ?: throw UpdateException("Unsupported update URL protocol.")
        conn.requestMethod = "GET"
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        conn.defaultUseCaches = false
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.setRequestProperty("Accept-Encoding", "identity")
        conn.setRequestProperty("Cache-Control", "no-store")
        conn.setRequestProperty("User-Agent", userAgent)
        return conn
    }

    companion object {
        const val CONNECT_TIMEOUT_MS = 10_000
        const val METADATA_READ_TIMEOUT_MS = 30_000
        const val DOWNLOAD_READ_TIMEOUT_MS = 60_000
        const val MAX_REDIRECTS = 10
        const val STREAM_BUFFER_BYTES = 64 * 1024

        private val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
    }
}
