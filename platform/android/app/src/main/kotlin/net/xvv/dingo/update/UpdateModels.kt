package net.xvv.dingo.update

import org.json.JSONObject

/**
 * States reported over `Dingo.androidUpdate` to the mobile UI (`src/mobile/androidUpdate.ts`).
 */
enum class UpdateState(val wireName: String) {
    IDLE("idle"),
    CHECKING("checking"),
    CURRENT("current"),
    AVAILABLE("available"),
    DOWNLOADING("downloading"),
    READY("ready"),
    INSTALLING("installing"),
    ERROR("error"),
}

/**
 * Stable, language-neutral reason for an error (or a noteworthy outcome such as a cancelled install). The UI words
 * it in the user's language from [wireName]; the English `error` text beside it is only a fallback for logs and for
 * failures that carry no code.
 */
enum class UpdateErrorCode(val wireName: String) {
    UNSUPPORTED_ACTION("unsupportedAction"),
    SIGNING_KEY("signingKey"),
    SERVER_URL("serverUrl"),
    CHECK_FIRST("checkFirst"),
    MANIFEST_INVALID("manifestInvalid"),
    STAGED_MISSING("stagedMissing"),
    STAGED_OBSOLETE("stagedObsolete"),
    PERMISSION_OPENED("permissionOpened"),
    PERMISSION_REQUIRED("permissionRequired"),
    DOWNLOAD_EMPTY("downloadEmpty"),
    DOWNLOAD_SIZE("downloadSize"),
    DOWNLOAD_HASH("downloadHash"),
    STAGED_EMPTY("stagedEmpty"),
    SESSION_CREATE("sessionCreate"),
    SESSION_COPY("sessionCopy"),
    INSTALL_PREPARE("installPrepare"),
    CONFIRM_MISSING("confirmMissing"),
    CONFIRM_LAUNCH("confirmLaunch"),
    INSTALL_CANCELLED("installCancelled"),
    INSTALL_STORAGE("installStorage"),
    INSTALL_CONFLICT("installConflict"),
    INSTALL_INCOMPATIBLE("installIncompatible"),
    INSTALL_INVALID("installInvalid"),
    INSTALL_BLOCKED("installBlocked"),
    INSTALL_TIMEOUT("installTimeout"),
    INSTALL_FAILED("installFailed"),
    NOT_INITIALIZED("notInitialized"),
}

/**
 * Snapshot serialized as JSON and returned from `ApkUpdates.request(action, serverUrl)`.
 */
data class UpdateSnapshot(
    val state: UpdateState,
    val version: String? = null,
    val received: Long? = null,
    val total: Long? = null,
    val error: String? = null,
    val notes: String? = null,
    /** Why `error` happened (or why an install was cancelled); `null` for failures with no stable reason. */
    val code: UpdateErrorCode? = null,
) {
    fun toJson(): String {
        val obj = JSONObject()
        obj.put("state", state.wireName)
        obj.put("version", version ?: JSONObject.NULL)
        obj.put("received", received ?: JSONObject.NULL)
        obj.put("total", total ?: JSONObject.NULL)
        obj.put("error", error ?: JSONObject.NULL)
        obj.put("notes", notes ?: JSONObject.NULL)
        obj.put("code", code?.wireName ?: JSONObject.NULL)
        return obj.toString()
    }
}

/**
 * Parsed and strictly verified `platforms.android` release metadata from a signed `latest.json`.
 */
data class VerifiedRelease(
    val version: String,
    val downloadUrl: String,
    val sha256Hex: String,
    val size: Long?,
    val notes: String?,
    val assetName: String,
)

/**
 * Information extracted from either the currently installed app or a downloaded candidate APK.
 */
data class ApkMetadata(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    /** SHA-256 digests of the signing certificate(s) currently active on the package. */
    val signingCertDigests: Set<String>,
    /** Whether the package uses a signing certificate rotation lineage (`hasMultipleSigners == false`). */
    val hasMultipleSigners: Boolean = false,
)

/**
 * Semver 2.0.0 version (MAJOR.MINOR.PATCH with optional pre-release / build metadata).
 * Precedence follows SemVer 2.0.0 §11 (build metadata does not participate in precedence, matching
 * `nsh-updater`).
 */
data class SemVer(
    val major: Long,
    val minor: Long,
    val patch: Long,
    val preRelease: List<String> = emptyList(),
) : Comparable<SemVer> {

    override fun compareTo(other: SemVer): Int {
        if (major != other.major) return major.compareTo(other.major)
        if (minor != other.minor) return minor.compareTo(other.minor)
        if (patch != other.patch) return patch.compareTo(other.patch)
        if (preRelease.isEmpty() && other.preRelease.isEmpty()) return 0
        if (preRelease.isEmpty()) return 1
        if (other.preRelease.isEmpty()) return -1

        val count = minOf(preRelease.size, other.preRelease.size)
        for (i in 0 until count) {
            val a = preRelease[i]
            val b = other.preRelease[i]
            if (a == b) continue
            val aNum = a.toLongOrNull()
            val bNum = b.toLongOrNull()
            return when {
                aNum != null && bNum != null -> aNum.compareTo(bNum)
                aNum != null -> -1 // Numeric identifiers always have lower precedence than non-numeric.
                bNum != null -> 1
                else -> a.compareTo(b)
            }
        }
        return preRelease.size.compareTo(other.preRelease.size)
    }

    companion object {
        private val CORE_REGEX = Regex("""^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$""")
        private val PRERELEASE_ID_REGEX = Regex("""^(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)$""")
        private val BUILD_ID_REGEX = Regex("""^[0-9A-Za-z-]+$""")

        /**
         * Parse a strict SemVer 2.0.0 string (`MAJOR.MINOR.PATCH[-prerelease][+build]`).
         */
        fun parse(raw: String): SemVer? {
            if (raw.isEmpty() || raw.length > 128) return null
            val withoutBuild = when (val plusIdx = raw.indexOf('+')) {
                -1 -> raw
                else -> {
                    val buildPart = raw.substring(plusIdx + 1)
                    if (buildPart.isEmpty()) return null
                    val buildIds = buildPart.split('.')
                    if (buildIds.any { it.isEmpty() || !BUILD_ID_REGEX.matches(it) }) return null
                    raw.substring(0, plusIdx)
                }
            }
            val dashIdx = withoutBuild.indexOf('-')
            val corePart = if (dashIdx == -1) withoutBuild else withoutBuild.substring(0, dashIdx)
            val prePart = if (dashIdx == -1) null else withoutBuild.substring(dashIdx + 1)

            val coreMatch = CORE_REGEX.matchEntire(corePart) ?: return null
            val major = coreMatch.groupValues[1].toLongOrNull() ?: return null
            val minor = coreMatch.groupValues[2].toLongOrNull() ?: return null
            val patch = coreMatch.groupValues[3].toLongOrNull() ?: return null

            val preIds = if (prePart == null) {
                emptyList()
            } else {
                if (prePart.isEmpty()) return null
                val parts = prePart.split('.')
                if (parts.any { it.isEmpty() || !PRERELEASE_ID_REGEX.matches(it) }) return null
                parts
            }
            return SemVer(major, minor, patch, preIds)
        }

        /**
         * Strictly `MAJOR.MINOR.PATCH` (no leading zeros, no pre-release or build suffix),
         * matching `tag_version` in `crates/dingo-core/src/update_proxy.rs` and `server/src/updates.rs`.
         */
        fun isStrictReleaseVersion(raw: String): Boolean = CORE_REGEX.matches(raw)
    }
}

class UpdateException(
    message: String,
    cause: Throwable? = null,
    val code: UpdateErrorCode? = null,
) : Exception(message, cause)

/**
 * The error snapshot for a failure: its [UpdateErrorCode] when it has one, otherwise only its own message (which is
 * `null`, not an English placeholder, when it has none, so the UI words a plain failure for the step itself).
 */
internal fun Throwable.toErrorSnapshot(version: String? = null, notes: String? = null): UpdateSnapshot =
    UpdateSnapshot(
        state = UpdateState.ERROR,
        version = version,
        error = message?.trim()?.takeIf { it.isNotEmpty() },
        notes = notes,
        code = (this as? UpdateException)?.code,
    )

class UpdateCancelledException(message: String = "Update download cancelled.") : Exception(message)
