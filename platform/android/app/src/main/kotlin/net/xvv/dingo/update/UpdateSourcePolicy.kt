package net.xvv.dingo.update

import java.net.InetAddress
import java.net.URI
import java.util.Locale

/**
 * Source selection, URL allowlist, and redirect validation policy for Android updates.
 *
 * Mirrors `crates/dingo-core/src/update_proxy.rs` and `server/src/updates.rs`:
 * - **Configured server mode**: if `serverUrl` is non-empty, ALL update traffic (manifest,
 *   signature, and APK download) goes exclusively to that server's `/v1/updates/` reverse proxy.
 *   An invalid `serverUrl` is an error and NEVER falls back to GitHub. Redirects must stay on the
 *   server's own origin under `<prefix>/v1/updates/`.
 * - **Direct mode**: if `serverUrl` is blank, ONLY the official GitHub repository's release URLs
 *   (`https://github.com/xvvnet/dingo/releases/...`) are allowed, and redirects may go only over
 *   HTTPS to `github.com` (official release URLs) or GitHub's release asset CDN hosts.
 * - **No fallback**: a failure in one mode never falls back to the other.
 */
sealed class UpdateSourcePolicy {
    abstract val manifestUrl: String
    abstract val signatureUrl: String

    /**
     * Validate and resolve the APK download URL declared in `platforms.android.url` for a release
     * of `version`. Enforces that the asset matches `Dingo-<version>-android-arm64-v8a.apk` and
     * maps official GitHub URLs onto the configured server's proxy in [Proxy] mode.
     */
    abstract fun resolveAssetUrl(version: String, rawAssetUrl: String): String

    /**
     * Whether a redirect from [fromUrl] to [nextUrl] may be followed.
     */
    abstract fun isRedirectAllowed(fromUrl: URI, nextUrl: URI): Boolean

    data class Proxy(
        /** Normalized server base URL (`https://host[:port][/prefix]`, no trailing slash). */
        val serverBaseUrl: String,
        val scheme: String,
        val host: String,
        val port: Int,
        /** Normalized path prefix, `""` or `"/dingo"` (no trailing slash). */
        val prefix: String,
    ) : UpdateSourcePolicy() {

        override val manifestUrl: String = route(MANIFEST_NAME)
        override val signatureUrl: String = route(SIGNATURE_NAME)

        private fun route(rest: String): String = "$serverBaseUrl$PROXY_PREFIX/$rest"

        override fun resolveAssetUrl(version: String, rawAssetUrl: String): String {
            val expectedAsset = expectedApkAssetName(version)
            val resolved = resolveAgainstBase(manifestUrl, rawAssetUrl)

            // 1. Exact proxy route on this server: `<serverBaseUrl>/v1/updates/v<version>/<expectedAsset>`
            val proxyPrefix = "$serverBaseUrl$PROXY_PREFIX/"
            if (resolved.startsWith(proxyPrefix)) {
                val rest = resolved.substring(proxyPrefix.length)
                if (!containsUnsafeUrlChars(resolved) && rest == "v$version/$expectedAsset") {
                    return resolved
                }
                throw UpdateException(
                    "Refusing an update package URL that the configured server does not serve.",
                )
            }

            // 2. Official GitHub release URL -> mapped onto this server's proxy route.
            val official = classifyOfficialUrl(resolved)
            if (official is OfficialUrl.AndroidApk &&
                official.tag == "v$version" &&
                official.assetName == expectedAsset
            ) {
                return route("${official.tag}/${official.assetName}")
            }

            throw UpdateException(
                "Refusing an update package URL that is not an official Android release for v$version.",
            )
        }

        override fun isRedirectAllowed(fromUrl: URI, nextUrl: URI): Boolean {
            if (!nextUrl.rawUserInfo.isNullOrEmpty()) return false
            val fromScheme = fromUrl.scheme?.lowercase(Locale.US) ?: return false
            val nextScheme = nextUrl.scheme?.lowercase(Locale.US) ?: return false
            if (nextScheme == "http" && fromScheme == "https") return false
            if (nextScheme != scheme) return false

            val nextHost = nextUrl.host?.lowercase(Locale.US) ?: return false
            val nextPort = effectivePort(nextScheme, nextUrl.port)
            if (nextHost != host || nextPort != port) return false

            val nextPath = nextUrl.rawPath ?: return false
            if (containsPathTrick(nextPath)) return false
            val requiredPrefix = "$prefix$PROXY_PREFIX/"
            return nextPath.startsWith(requiredPrefix)
        }
    }

    data object Direct : UpdateSourcePolicy() {
        override val manifestUrl: String =
            "https://$OFFICIAL_HOST/$OFFICIAL_OWNER/$OFFICIAL_REPO/releases/latest/download/$MANIFEST_NAME"
        override val signatureUrl: String =
            "https://$OFFICIAL_HOST/$OFFICIAL_OWNER/$OFFICIAL_REPO/releases/latest/download/$SIGNATURE_NAME"

        override fun resolveAssetUrl(version: String, rawAssetUrl: String): String {
            val expectedAsset = expectedApkAssetName(version)
            val resolved = resolveAgainstBase(manifestUrl, rawAssetUrl)
            val official = classifyOfficialUrl(resolved)
            if (official is OfficialUrl.AndroidApk &&
                official.tag == "v$version" &&
                official.assetName == expectedAsset
            ) {
                return resolved
            }
            throw UpdateException(
                "Refusing an update package URL that is not an official Android release for v$version.",
            )
        }

        override fun isRedirectAllowed(fromUrl: URI, nextUrl: URI): Boolean {
            if (!nextUrl.rawUserInfo.isNullOrEmpty()) return false
            val nextScheme = nextUrl.scheme?.lowercase(Locale.US) ?: return false
            if (nextScheme != "https") return false
            if (nextUrl.port != -1 && nextUrl.port != 443) return false
            val nextHost = nextUrl.host?.lowercase(Locale.US) ?: return false
            if (nextHost == OFFICIAL_HOST) {
                return classifyOfficialUrl(nextUrl.toASCIIString()) != null
            }
            return nextHost in OFFICIAL_REDIRECT_HOSTS
        }
    }

    sealed class OfficialUrl {
        data object LatestManifest : OfficialUrl()
        data object LatestSignature : OfficialUrl()
        data class AndroidApk(val tag: String, val version: String, val assetName: String) : OfficialUrl()
        data class ReleaseFile(val tag: String, val name: String) : OfficialUrl()
    }

    companion object {
        const val OFFICIAL_HOST = "github.com"
        const val OFFICIAL_OWNER = "xvvnet"
        const val OFFICIAL_REPO = "dingo"
        const val PROXY_PREFIX = "/v1/updates"
        const val MANIFEST_NAME = "latest.json"
        const val SIGNATURE_NAME = "latest.json.sig"
        const val MAX_API_URL_BYTES = 2048

        val OFFICIAL_REDIRECT_HOSTS: Set<String> = setOf(
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com",
        )

        private val PLAIN_FILE_REGEX = Regex("""^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$""")

        /**
         * Build the strict [UpdateSourcePolicy] from the configured server URL supplied by the
         * trusted native layer.
         *
         * - Blank -> [Direct] (official GitHub release feed only).
         * - Non-blank -> [Proxy] (that server's `/v1/updates/` proxy only). Invalid URLs throw
         *   [UpdateException] and never fall back to [Direct].
         */
        fun fromServerUrl(serverUrl: String?): UpdateSourcePolicy {
            val trimmed = serverUrl?.trim().orEmpty()
            if (trimmed.isEmpty()) {
                return Direct
            }
            return parseProxyBase(trimmed)
        }

        /**
         * Expected Android release APK filename for `version`: `Dingo-<version>-android-arm64-v8a.apk`.
         */
        fun expectedApkAssetName(version: String): String {
            if (!SemVer.isStrictReleaseVersion(version)) {
                throw UpdateException("Unsupported release version format: $version")
            }
            return "Dingo-$version-android-arm64-v8a.apk"
        }

        /**
         * Validate a configured Dingo server URL following `crates/dingo-core/src/config.rs`'s
         * `validate_api_url` rules:
         * - `https://` required, except `http://` is permitted strictly for loopback hosts
         *   (`localhost`, `127.0.0.0/8`, `::1`).
         * - No credentials, no query string, no fragment, no control characters, no trailing slash.
         */
        fun parseProxyBase(raw: String): Proxy {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) {
                throw UpdateException("Configured server URL cannot be empty.")
            }
            if (trimmed.toByteArray(Charsets.UTF_8).size > MAX_API_URL_BYTES) {
                throw UpdateException("Configured server URL exceeds maximum allowed length.")
            }
            if (trimmed.any { it.code < 0x20 || it.code == 0x7F || it.isWhitespace() }) {
                throw UpdateException("Configured server URL contains invalid characters.")
            }
            if (trimmed.endsWith('/')) {
                throw UpdateException("Configured server URL must not end with a trailing slash.")
            }
            val schemeSep = trimmed.indexOf("://")
            if (schemeSep <= 0) {
                throw UpdateException("Configured server URL is invalid.")
            }
            val authoritySlice = trimmed.substring(schemeSep + 3).substringBefore('/').substringBefore('?').substringBefore('#')
            if (authoritySlice.contains('@')) {
                throw UpdateException("Configured server URL must not contain credentials.")
            }

            val uri = try {
                URI(trimmed)
            } catch (e: Exception) {
                throw UpdateException("Configured server URL is invalid.", e)
            }

            if (!uri.rawUserInfo.isNullOrEmpty()) {
                throw UpdateException("Configured server URL must not contain credentials.")
            }
            if (uri.rawQuery != null || uri.rawFragment != null) {
                throw UpdateException("Configured server URL must not contain query parameters or fragments.")
            }
            val scheme = uri.scheme?.lowercase(Locale.US)
                ?: throw UpdateException("Configured server URL must specify a scheme.")
            val host = uri.host?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
                ?: throw UpdateException("Configured server URL must specify a host.")
            if (uri.port == 0 || uri.port > 65535) {
                throw UpdateException("Configured server URL has an invalid port.")
            }

            when (scheme) {
                "https" -> Unit
                "http" -> {
                    if (!isLoopbackHost(host)) {
                        throw UpdateException("Configured server URL must use HTTPS.")
                    }
                }
                else -> throw UpdateException("Configured server URL scheme '$scheme' is unsupported; use HTTPS.")
            }

            val rawPath = uri.rawPath.orEmpty()
            if (containsPathTrick(rawPath)) {
                throw UpdateException("Configured server URL path is invalid.")
            }
            val cleanPrefix = rawPath.trimEnd('/')
            val port = effectivePort(scheme, uri.port)
            val normalizedHost = if (host.contains(':') && !host.startsWith('[')) "[$host]" else host
            val portSuffix = if (isDefaultPort(scheme, port)) "" else ":$port"
            val normalizedUrl = "$scheme://$normalizedHost$portSuffix$cleanPrefix"

            return Proxy(
                serverBaseUrl = normalizedUrl,
                scheme = scheme,
                host = host,
                port = port,
                prefix = cleanPrefix,
            )
        }

        /**
         * Strictly classify an official GitHub release URL of `xvvnet/dingo`. Refuses encodings,
         * backslashes, uppercase host/scheme, explicit ports, credentials, query strings,
         * fragments, or traversal segments (matching `crates/dingo-core/src/update_proxy.rs`).
         */
        fun classifyOfficialUrl(url: String): OfficialUrl? {
            if (url.isEmpty()) return null
            if (containsUnsafeUrlChars(url)) return null
            val prefix = "https://$OFFICIAL_HOST/$OFFICIAL_OWNER/$OFFICIAL_REPO/releases/"
            if (!url.startsWith(prefix)) return null

            val uri = try {
                URI(url)
            } catch (_: Exception) {
                return null
            }
            if (uri.scheme != "https" ||
                uri.host != OFFICIAL_HOST ||
                uri.port != -1 ||
                !uri.rawUserInfo.isNullOrEmpty() ||
                uri.rawQuery != null ||
                uri.rawFragment != null
            ) {
                return null
            }
            if (uri.normalize().toASCIIString() != url) return null

            val rest = url.substring(prefix.length)
            val segments = rest.split('/')
            return when {
                segments.size == 3 && segments[0] == "latest" && segments[1] == "download" -> {
                    when (segments[2]) {
                        MANIFEST_NAME -> OfficialUrl.LatestManifest
                        SIGNATURE_NAME -> OfficialUrl.LatestSignature
                        else -> null
                    }
                }
                segments.size == 3 && segments[0] == "download" -> {
                    val tag = segments[1]
                    val name = segments[2]
                    val version = tagVersion(tag) ?: return null
                    if (name == "Dingo-$version-android-arm64-v8a.apk") {
                        OfficialUrl.AndroidApk(tag = tag, version = version, assetName = name)
                    } else if (PLAIN_FILE_REGEX.matches(name)) {
                        OfficialUrl.ReleaseFile(tag = tag, name = name)
                    } else {
                        null
                    }
                }
                else -> null
            }
        }

        /**
         * `1.6.5` for `v1.6.5`, strictly `vMAJOR.MINOR.PATCH` with no leading zeros.
         */
        fun tagVersion(tag: String): String? {
            if (!tag.startsWith('v')) return null
            val version = tag.substring(1)
            return if (SemVer.isStrictReleaseVersion(version)) version else null
        }

        /**
         * Resolve a possibly relative URL against `baseUrl` (matching `nsh-updater::resolve`).
         */
        fun resolveAgainstBase(baseUrl: String, candidate: String): String {
            val trimmed = candidate.trim()
            if (trimmed.isEmpty()) {
                throw UpdateException("Update asset URL is empty.")
            }
            val schemeIdx = trimmed.indexOf("://")
            if (schemeIdx > 0) {
                val scheme = trimmed.substring(0, schemeIdx)
                if (scheme.all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' }) {
                    return trimmed
                }
            }
            if (trimmed.startsWith("//")) {
                throw UpdateException("Protocol-relative update URLs are not allowed.")
            }
            val baseNoQuery = baseUrl.substringBefore('?').substringBefore('#')
            if (trimmed.startsWith('/')) {
                val schemeEnd = baseNoQuery.indexOf("://")
                if (schemeEnd > 0) {
                    val rest = baseNoQuery.substring(schemeEnd + 3)
                    val originEnd = rest.indexOf('/')
                    val origin = if (originEnd == -1) baseNoQuery else baseNoQuery.substring(0, schemeEnd + 3 + originEnd)
                    return origin + trimmed
                }
            }
            val lastSlash = baseNoQuery.lastIndexOf('/')
            return if (lastSlash >= 0) {
                baseNoQuery.substring(0, lastSlash + 1) + trimmed
            } else {
                trimmed
            }
        }

        private fun containsUnsafeUrlChars(url: String): Boolean {
            for (ch in url) {
                if (ch == '%' || ch == '\\' || ch == '?' || ch == '#' || ch == ' ' || ch.code < 0x20 || ch.code == 0x7F) {
                    return true
                }
            }
            return false
        }

        private fun containsPathTrick(rawPath: String): Boolean {
            if (rawPath.contains('%') || rawPath.contains('\\')) return true
            val segments = rawPath.split('/')
            return segments.any { it == "." || it == ".." }
        }

        private fun effectivePort(scheme: String, port: Int): Int = when {
            port != -1 -> port
            scheme == "https" -> 443
            scheme == "http" -> 80
            else -> -1
        }

        private fun isDefaultPort(scheme: String, port: Int): Boolean =
            (scheme == "https" && port == 443) || (scheme == "http" && port == 80)

        private fun isLoopbackHost(host: String): Boolean {
            val bare = host.removePrefix("[").removeSuffix("]")
            if (bare.equals("localhost", ignoreCase = true)) return true
            if (bare == "::1" || bare == "0:0:0:0:0:0:0:1") return true
            // Check IPv4 numeric loopback 127.0.0.0/8 without doing DNS lookups.
            val parts = bare.split('.')
            if (parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }) {
                return parts[0].toInt() == 127
            }
            // Fallback for compressed IPv6 numeric literals only (contains ':' and no letters outside hex).
            if (bare.contains(':') && bare.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) {
                return try {
                    InetAddress.getByName(bare).isLoopbackAddress
                } catch (_: Exception) {
                    false
                }
            }
            return false
        }
    }
}
