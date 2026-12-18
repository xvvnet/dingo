#ifndef DINGO_HOST_H
#define DINGO_HOST_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Synchronous macOS Network Extension & System Extension host bridge.
 *
 * Threading:
 *   This function blocks while waiting on macOS SystemExtensions /
 *   NetworkExtension async callbacks (with bounded timeouts). Callers MUST
 *   invoke it from a background worker thread, never from the main thread.
 *
 * Input:
 *   NUL-terminated UTF-8 JSON object:
 *     {"action":"status"|"connect"|"disconnect"|"reload",
 *      "yaml":"...",
 *      "revision":1,
 *      "diagnostics":false,
 *      "expiresAt":1797600000}
 *   ("yaml" and "revision" are required for "connect" and "reload".
 *    "diagnostics" is an optional boolean (default false) on "status", "connect", and "reload".
 *    "expiresAt" is an optional Unix seconds timestamp on "connect", "reload", and "status";
 *    on "status", it renews tunnel expiry only when "revision" matches the active revision.)
 *
 * Output:
 *   Heap-allocated (strdup) NUL-terminated UTF-8 JSON object matching the
 *   Snapshot tunnel fields:
 *     {"state":"disconnected"|"connecting"|"connected"|"disconnecting"|"error",
 *      "uploaded":0,"downloaded":0,"connectedAt":null,"error":null,"revision":0}
 *   For "status", output also includes:
 *     - `"connections":[...]` (non-empty only when connected and `diagnostics` is true;
 *       ended TCP/UDP samples with sanitized `{id, startedAt, endedAt, domain, uploaded,
 *       downloaded, route, rule, policy, outbound, network, status, latencyMs}`)
 *     - `"activeTcp":0` (live user TCP connection count, independent of diagnostics/reporting)
 *     - `"flows":[...]` (bounded newest live & recently ended TCP/UDP flows by stable UUID,
 *       with `{id, startedAt, endedAt, domain, rule, policy, outbound, uploaded, downloaded,
 *       count, network, status, latencyMs}`)
 *     - `"partial":false` (true when flow sampling/overflow or IPC degradation occurred)
 *   `connectedAt` is Unix epoch milliseconds (integer) or null.
 *   `revision` is 0 when unknown.
 *
 * Ownership:
 *   Caller owns the returned C string and MUST free it with free().
 */
char *dingo_host_request(const char *json);

#ifdef __cplusplus
}
#endif

#endif /* DINGO_HOST_H */
