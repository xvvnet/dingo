package net.xvv.dingo.update

import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Verifies a signed `latest.json` + `latest.json.sig` pair for Android:
 * 1. Bounds check on manifest & signature payload sizes.
 * 2. Strict Ed25519 signature verification against the pinned official `publicKeyBase64`.
 * 3. Manifest JSON parsing:
 *    - `id` must match the expected app ID (`net.xvv.dingo` for release, or debug base ID).
 *    - `version` must be a valid strict SemVer `MAJOR.MINOR.PATCH` strictly newer than the
 *      installed app's version (pre-release / build suffixes on the installed app's debug
 *      `versionName`, e.g. `1.6.5-debug`, are handled per SemVer 2.0.0).
 *    - `platforms.android` must exist, provide a valid 64-hex-char `sha256`, an in-bounds `size`
 *      (if present), and an asset `url` allowed by [sourcePolicy] for `Dingo-<version>-android-arm64-v8a.apk`.
 *
 * Returns `null` when the manifest is validly signed and well-formed, but offers no newer
 * Android release (already up to date, or no `platforms.android` entry).
 * Throws [UpdateException] on any signature, trust, format, or policy violation.
 */
object UpdateManifestVerifier {
    const val PLATFORM_KEY = "android"
    const val RELEASE_APP_ID = "net.xvv.dingo"
    const val MAX_MANIFEST_BYTES: Long = 256L * 1024L
    const val MAX_SIGNATURE_BYTES: Long = 4L * 1024L
    const val MAX_APK_BYTES: Long = 256L * 1024L * 1024L

    private val SHA256_HEX_REGEX = Regex("""^[0-9a-fA-F]{64}$""")

    fun verifySignedManifest(
        publicKeyBase64: String,
        expectedAppId: String,
        installedVersionName: String,
        sourcePolicy: UpdateSourcePolicy,
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
    ): VerifiedRelease? {
        if (manifestBytes.size.toLong() > MAX_MANIFEST_BYTES ||
            signatureBytes.size.toLong() > MAX_SIGNATURE_BYTES
        ) {
            throw UpdateException("Update manifest or signature exceeds maximum allowed size.")
        }

        // 1. Cryptographic signature check FIRST, before trusting or parsing any JSON.
        UpdateSignatureVerifier.verifyManifestSignature(
            publicKeyBase64 = publicKeyBase64,
            manifestBytes = manifestBytes,
            signatureBytes = signatureBytes,
        )

        // 2. Parse UTF-8 JSON manifest.
        val manifestText = try {
            String(manifestBytes, StandardCharsets.UTF_8)
        } catch (e: Exception) {
            throw UpdateException("Update manifest is not valid UTF-8.", e)
        }
        val root = try {
            JSONObject(manifestText)
        } catch (e: Exception) {
            throw UpdateException("Update manifest is malformed JSON.", e)
        }

        // 3. Validate application ID.
        val manifestId = root.optNonNullString("id").orEmpty()
        val canonicalExpectedId = canonicalAppId(expectedAppId)
        if (manifestId.isEmpty() || manifestId != canonicalExpectedId) {
            throw UpdateException("Update manifest app ID '$manifestId' does not match '$canonicalExpectedId'.")
        }

        // 4. Validate and compare version.
        val manifestVersionRaw = root.optNonNullString("version")
            ?: throw UpdateException("Update manifest is missing version.")
        val manifestSemVer = SemVer.parse(manifestVersionRaw)
            ?: throw UpdateException("Update manifest has an invalid version: $manifestVersionRaw")

        val installedSemVer = parseInstalledVersion(installedVersionName)
            ?: throw UpdateException("Installed app version '$installedVersionName' is not valid SemVer.")

        if (manifestSemVer <= installedSemVer) {
            return null
        }

        // 5. Inspect platforms.android entry.
        val platforms = root.optJSONObject("platforms") ?: return null
        val androidEntry = platforms.optJSONObject(PLATFORM_KEY) ?: return null

        // Only strict MAJOR.MINOR.PATCH release tags have proxy-allowlisted APK filenames.
        if (!SemVer.isStrictReleaseVersion(manifestVersionRaw)) {
            throw UpdateException("Android update version '$manifestVersionRaw' must be MAJOR.MINOR.PATCH.")
        }

        val rawUrl = androidEntry.optNonNullString("url")
            ?: throw UpdateException("Update manifest Android entry is missing url.")

        val sha256 = androidEntry.optNonNullString("sha256").orEmpty()
        if (!SHA256_HEX_REGEX.matches(sha256)) {
            throw UpdateException("Update manifest Android entry is missing a valid SHA-256 hash.")
        }

        val size: Long? = if (androidEntry.has("size") && !androidEntry.isNull("size")) {
            val rawVal = androidEntry.opt("size")
            if (rawVal !is Number || rawVal is Double || rawVal is Float) {
                throw UpdateException("Update package size must be an integer.")
            }
            val rawSize = rawVal.toLong()
            if (rawSize <= 0L || rawSize > MAX_APK_BYTES) {
                throw UpdateException("Update package size ($rawSize bytes) is out of bounds.")
            }
            rawSize
        } else {
            null
        }

        val downloadUrl = sourcePolicy.resolveAssetUrl(manifestVersionRaw, rawUrl)
        val notes = root.optNonNullString("notes")

        return VerifiedRelease(
            version = manifestVersionRaw,
            downloadUrl = downloadUrl,
            sha256Hex = sha256.lowercase(),
            size = size,
            notes = notes,
            assetName = UpdateSourcePolicy.expectedApkAssetName(manifestVersionRaw),
        )
    }

    /**
     * Normalize `net.xvv.dingo.debug` to `net.xvv.dingo` for matching against the official
     * manifest `id`, while still requiring the actual APK packageName to match the installed
     * packageName during [ApkFileVerifier] validation.
     */
    internal fun canonicalAppId(packageName: String): String =
        if (packageName.endsWith(".debug")) packageName.removeSuffix(".debug") else packageName

    /**
     * Parse the installed app's `versionName`, stripping `-debug` / `-ci-unsigned` suffixes if
     * necessary so `1.6.5-debug` compares against release `1.6.5` as already on `1.6.5` (not older
     * than `1.6.5` due to SemVer pre-release ordering).
     */
    internal fun parseInstalledVersion(installedVersionName: String): SemVer? {
        val trimmed = installedVersionName.trim()
        val base = when {
            trimmed.endsWith("-debug") -> trimmed.removeSuffix("-debug")
            trimmed.endsWith("-ci-unsigned") -> trimmed.removeSuffix("-ci-unsigned")
            else -> trimmed
        }
        return SemVer.parse(base)
    }

    /**
     * Check whether a staged manifest on disk is invalid or no longer newer than the installed
     * version, without requiring a network source policy.
     */
    internal fun isStagedManifestObsoleteOrInvalid(
        publicKeyBase64: String,
        expectedAppId: String,
        installedVersionName: String,
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        return try {
            UpdateSignatureVerifier.verifyManifestSignature(publicKeyBase64, manifestBytes, signatureBytes)
            val root = JSONObject(String(manifestBytes, StandardCharsets.UTF_8))
            val manifestId = root.optNonNullString("id") ?: return true
            if (manifestId != canonicalAppId(expectedAppId)) return true
            val manifestVersion = root.optNonNullString("version") ?: return true
            val manifestSemVer = SemVer.parse(manifestVersion) ?: return true
            val installedSemVer = parseInstalledVersion(installedVersionName) ?: return true
            manifestSemVer <= installedSemVer
        } catch (_: Exception) {
            true
        }
    }

    private fun JSONObject.optNonNullString(key: String): String? {
        if (!has(key) || isNull(key)) return null
        val value = opt(key)
        return (value as? String)?.trim()?.takeIf { it.isNotEmpty() }
    }
}
