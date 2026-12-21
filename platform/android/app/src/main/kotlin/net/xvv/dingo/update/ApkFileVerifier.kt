package net.xvv.dingo.update

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.security.MessageDigest

/**
 * Reads [ApkMetadata] from the currently installed app and from a downloaded APK file.
 * Abstracted as an interface so [ApkFileVerifier] and [UpdateEngine] can be thoroughly unit-tested
 * on the local JVM without an Android device or emulator.
 */
interface ApkPackageInspector {
    fun inspectInstalledApp(): ApkMetadata
    fun inspectArchive(apkFile: File): ApkMetadata
}

/**
 * Android [PackageManager]-backed [ApkPackageInspector] compatible with API 29..36.
 */
class AndroidApkPackageInspector(
    private val context: Context,
) : ApkPackageInspector {

    override fun inspectInstalledApp(): ApkMetadata {
        val pm = context.packageManager
        val pkgName = context.packageName
        val info = getInstalledPackageInfo(pm, pkgName)
            ?: throw UpdateException("Unable to inspect installed Dingo package metadata.")
        return extractMetadata(info, expectedFallbackPackageName = pkgName)
    }

    override fun inspectArchive(apkFile: File): ApkMetadata {
        val pm = context.packageManager
        val info = getArchivePackageInfo(pm, apkFile.absolutePath)
            ?: throw UpdateException("Downloaded APK is invalid, corrupt, or unsigned.")
        return extractMetadata(info, expectedFallbackPackageName = null)
    }

    @Suppress("DEPRECATION")
    private fun getInstalledPackageInfo(pm: PackageManager, packageName: String): PackageInfo? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        } catch (_: Exception) {
            null
        }
    }

    @Suppress("DEPRECATION")
    private fun getArchivePackageInfo(pm: PackageManager, archivePath: String): PackageInfo? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    archivePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                pm.getPackageArchiveInfo(archivePath, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun extractMetadata(info: PackageInfo, expectedFallbackPackageName: String?): ApkMetadata {
        val packageName = info.packageName?.takeIf { it.isNotEmpty() }
            ?: expectedFallbackPackageName
            ?: throw UpdateException("APK is missing a package name.")
        val versionName = info.versionName?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw UpdateException("APK is missing a versionName.")
        val versionCode = info.longVersionCode

        val signingInfo = info.signingInfo
            ?: throw UpdateException("APK is missing signing certificate information.")
        val signers = signingInfo.apkContentsSigners
        if (signers == null || signers.isEmpty()) {
            throw UpdateException("APK has no signing certificates.")
        }
        val digests = signers.map { sig -> sha256Hex(sig.toByteArray()) }.toSet()
        if (digests.isEmpty()) {
            throw UpdateException("APK has no valid signing certificate digests.")
        }
        return ApkMetadata(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            signingCertDigests = digests,
            hasMultipleSigners = signingInfo.hasMultipleSigners(),
        )
    }

    companion object {
        internal fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return bytesToHex(digest)
        }
    }
}

/**
 * Strictly verifies a downloaded APK file before it can be staged as ready or handed to
 * `PackageInstaller`:
 * - Regular non-symlink file with non-zero size within bounds and matching manifest `size`.
 * - Exact SHA-256 digest matching the signed manifest's `platforms.android.sha256`.
 * - Exact `packageName` matching the installed app.
 * - `versionName` matching the signed manifest's `version` and strictly newer SemVer than installed.
 * - Strictly increasing `versionCode` (`candidate.versionCode > installed.versionCode`).
 * - Exact signing certificate digest set matching the installed app.
 */
object ApkFileVerifier {
    private const val HASH_BUFFER_BYTES = 64 * 1024

    fun verifyDownloadedApk(
        apkFile: File,
        expectedRelease: VerifiedRelease,
        inspector: ApkPackageInspector,
    ): ApkMetadata {
        verifyRegularFile(apkFile, expectedRelease.size)

        val actualSha256 = computeFileSha256(apkFile)
        if (!constantTimeEquals(actualSha256, expectedRelease.sha256Hex.lowercase())) {
            throw UpdateException(
                "Downloaded APK SHA-256 does not match the signed manifest.",
            )
        }

        val installed = inspector.inspectInstalledApp()
        val candidate = inspector.inspectArchive(apkFile)
        verifyPackageMetadata(
            installed = installed,
            candidate = candidate,
            expectedRelease = expectedRelease,
        )
        return candidate
    }

    fun verifyPackageMetadata(
        installed: ApkMetadata,
        candidate: ApkMetadata,
        expectedRelease: VerifiedRelease,
    ) {
        if (candidate.packageName != installed.packageName) {
            throw UpdateException(
                "Downloaded APK package '${candidate.packageName}' does not match '${installed.packageName}'.",
            )
        }

        if (candidate.versionName != expectedRelease.version) {
            throw UpdateException(
                "Downloaded APK version '${candidate.versionName}' does not match manifest version '${expectedRelease.version}'.",
            )
        }

        val installedSemVer = UpdateManifestVerifier.parseInstalledVersion(installed.versionName)
            ?: throw UpdateException("Installed version '${installed.versionName}' is not valid SemVer.")
        val candidateSemVer = SemVer.parse(candidate.versionName)
            ?: throw UpdateException("Downloaded APK version '${candidate.versionName}' is not valid SemVer.")
        if (candidateSemVer <= installedSemVer) {
            throw UpdateException(
                "Downloaded APK version '${candidate.versionName}' is not newer than installed '${installed.versionName}'.",
            )
        }

        if (candidate.versionCode <= installed.versionCode) {
            throw UpdateException(
                "Downloaded APK versionCode (${candidate.versionCode}) must be greater than installed (${installed.versionCode}).",
            )
        }

        if (installed.signingCertDigests.isEmpty() || candidate.signingCertDigests.isEmpty()) {
            throw UpdateException("Missing signing certificate digests for APK verification.")
        }
        if (candidate.hasMultipleSigners != installed.hasMultipleSigners ||
            candidate.signingCertDigests != installed.signingCertDigests
        ) {
            throw UpdateException(
                "Downloaded APK signing certificate does not match the installed app.",
            )
        }
    }

    internal fun verifyRegularFile(file: File, expectedSize: Long?) {
        val path = file.toPath()
        if (!Files.exists(path) || Files.isSymbolicLink(path) || !Files.isRegularFile(path)) {
            throw UpdateException("Downloaded APK file is missing or not a regular file.")
        }
        val actualSize = file.length()
        if (actualSize <= 0L) {
            throw UpdateException("Downloaded APK file is empty.")
        }
        if (actualSize > UpdateManifestVerifier.MAX_APK_BYTES) {
            throw UpdateException("Downloaded APK exceeds maximum allowed size.")
        }
        if (expectedSize != null && actualSize != expectedSize) {
            throw UpdateException(
                "Downloaded APK size ($actualSize bytes) does not match manifest ($expectedSize bytes).",
            )
        }
    }

    fun computeFileSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(HASH_BUFFER_BYTES)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                md.update(buf, 0, read)
            }
        }
        return bytesToHex(md.digest())
    }

    internal fun constantTimeEquals(a: String, b: String): Boolean {
        val ab = a.toByteArray(Charsets.US_ASCII)
        val bb = b.toByteArray(Charsets.US_ASCII)
        return MessageDigest.isEqual(ab, bb)
    }
}

internal fun bytesToHex(bytes: ByteArray): String {
    val hexChars = CharArray(bytes.size * 2)
    val digits = "0123456789abcdef"
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        hexChars[i * 2] = digits[v ushr 4]
        hexChars[i * 2 + 1] = digits[v and 0x0F]
    }
    return String(hexChars)
}
