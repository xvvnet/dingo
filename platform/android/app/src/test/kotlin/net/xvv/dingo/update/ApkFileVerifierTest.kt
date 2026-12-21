package net.xvv.dingo.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

class ApkFileVerifierTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val certA = "11".repeat(32)
    private val certB = "22".repeat(32)

    private val installed = ApkMetadata(
        packageName = "net.xvv.dingo",
        versionName = "1.6.5",
        versionCode = 17L,
        signingCertDigests = setOf(certA),
    )

    private fun releaseFor(apkBytes: ByteArray, version: String = "1.7.0"): VerifiedRelease {
        val file = tempFolder.newFile("hash-${System.nanoTime()}.apk")
        file.writeBytes(apkBytes)
        val sha = ApkFileVerifier.computeFileSha256(file)
        file.delete()
        return VerifiedRelease(
            version = version,
            downloadUrl = "https://github.com/xvvnet/dingo/releases/download/v$version/Dingo-$version-android-arm64-v8a.apk",
            sha256Hex = sha,
            size = apkBytes.size.toLong(),
            notes = null,
            assetName = "Dingo-$version-android-arm64-v8a.apk",
        )
    }

    private fun fakeInspector(candidate: ApkMetadata): ApkPackageInspector = object : ApkPackageInspector {
        override fun inspectInstalledApp(): ApkMetadata = installed
        override fun inspectArchive(apkFile: File): ApkMetadata = candidate
    }

    @Test
    fun acceptsValidApkMatchingHashSizePackageVersionAndCert() {
        val bytes = "fake-apk-payload-1.7.0".toByteArray()
        val apk = tempFolder.newFile("update.apk").apply { writeBytes(bytes) }
        val release = releaseFor(bytes)
        val candidate = ApkMetadata(
            packageName = "net.xvv.dingo",
            versionName = "1.7.0",
            versionCode = 18L,
            signingCertDigests = setOf(certA),
        )

        val verified = ApkFileVerifier.verifyDownloadedApk(apk, release, fakeInspector(candidate))
        assertEquals(candidate, verified)
    }

    @Test
    fun rejectsWrongHashWrongSizeEmptyOrSymlinkedApk() {
        val bytes = "fake-apk-payload-1.7.0".toByteArray()
        val release = releaseFor(bytes)
        val candidate = ApkMetadata("net.xvv.dingo", "1.7.0", 18L, setOf(certA))

        // Hash mismatch (same length, different content)
        val wrongHashApk = tempFolder.newFile("wrong-hash.apk").apply {
            writeBytes("fake-apk-payload-1.7.1".toByteArray())
        }
        assertThrows(UpdateException::class.java) {
            ApkFileVerifier.verifyDownloadedApk(wrongHashApk, release, fakeInspector(candidate))
        }

        // Size mismatch
        val wrongSizeApk = tempFolder.newFile("wrong-size.apk").apply { writeBytes("short".toByteArray()) }
        assertThrows(UpdateException::class.java) {
            ApkFileVerifier.verifyDownloadedApk(wrongSizeApk, release, fakeInspector(candidate))
        }

        // Empty file
        val emptyApk = tempFolder.newFile("empty.apk")
        assertThrows(UpdateException::class.java) {
            ApkFileVerifier.verifyDownloadedApk(emptyApk, release.copy(size = null), fakeInspector(candidate))
        }

        // Symlinked file
        val realTarget = tempFolder.newFile("real.apk").apply { writeBytes(bytes) }
        val linkFile = File(tempFolder.root, "link.apk")
        Files.createSymbolicLink(linkFile.toPath(), realTarget.toPath())
        assertThrows(UpdateException::class.java) {
            ApkFileVerifier.verifyDownloadedApk(linkFile, release, fakeInspector(candidate))
        }
    }

    @Test
    fun higherVersionCodeCannotOverrideAnEqualOrOlderRelease() {
        for (version in listOf(installed.versionName, "1.6.4")) {
            val candidate = installed.copy(versionName = version, versionCode = installed.versionCode + 1)
            val release = releaseFor("apk".toByteArray(), version)
            assertThrows("Expected rejection for $version", UpdateException::class.java) {
                ApkFileVerifier.verifyPackageMetadata(installed, candidate, release)
            }
        }
    }

    @Test
    fun rejectsMismatchedPackageVersionDowngradeOrSigningCert() {
        val bytes = "fake-apk-payload-1.7.0".toByteArray()
        val apk = tempFolder.newFile("candidate.apk").apply { writeBytes(bytes) }
        val release = releaseFor(bytes, "1.7.0")

        val badCandidates = listOf(
            // Wrong package name
            ApkMetadata("net.xvv.dingo.evil", "1.7.0", 18L, setOf(certA)),
            ApkMetadata("net.xvv.dingo.debug", "1.7.0", 18L, setOf(certA)),
            // Version name does not match signed manifest
            ApkMetadata("net.xvv.dingo", "1.7.1", 18L, setOf(certA)),
            // Equal versionCode (not increasing)
            ApkMetadata("net.xvv.dingo", "1.7.0", 17L, setOf(certA)),
            // Lower versionCode (downgrade)
            ApkMetadata("net.xvv.dingo", "1.7.0", 16L, setOf(certA)),
            // Wrong signing certificate
            ApkMetadata("net.xvv.dingo", "1.7.0", 18L, setOf(certB)),
            // Missing signing certificate
            ApkMetadata("net.xvv.dingo", "1.7.0", 18L, emptySet()),
            // Multiple signers mismatch
            ApkMetadata("net.xvv.dingo", "1.7.0", 18L, setOf(certA), hasMultipleSigners = true),
        )

        for (candidate in badCandidates) {
            assertThrows("Expected rejection for $candidate", UpdateException::class.java) {
                ApkFileVerifier.verifyDownloadedApk(apk, release, fakeInspector(candidate))
            }
        }
    }
}
