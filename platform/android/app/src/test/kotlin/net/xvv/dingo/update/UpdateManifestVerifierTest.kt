package net.xvv.dingo.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets

class UpdateManifestVerifierTest {

    private val validSha = "a".repeat(64)

    @Test
    fun verifiesSignedManifestForNewerAndroidRelease() {
        val (pubB64, seed) = UpdateSignatureVerifierTest.testKeyPair(0x11)
        val manifest = """
            {
              "id": "net.xvv.dingo",
              "version": "1.7.0",
              "notes": "Faster reconnects",
              "platforms": {
                "android": {
                  "url": "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
                  "sha256": "${validSha.uppercase()}",
                  "size": 123456
                }
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sig = UpdateSignatureVerifierTest.signManifest(seed, manifest)

        val directRelease = UpdateManifestVerifier.verifySignedManifest(
            publicKeyBase64 = pubB64,
            expectedAppId = "net.xvv.dingo",
            installedVersionName = "1.6.5",
            sourcePolicy = UpdateSourcePolicy.Direct,
            manifestBytes = manifest,
            signatureBytes = sig,
        )
        assertNotNull(directRelease)
        assertEquals("1.7.0", directRelease!!.version)
        assertEquals(validSha, directRelease.sha256Hex)
        assertEquals(123456L, directRelease.size)
        assertEquals("Faster reconnects", directRelease.notes)
        assertEquals(
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            directRelease.downloadUrl,
        )

        // With a configured server, the official GitHub URL is mapped to the server's proxy route.
        val proxyPolicy = UpdateSourcePolicy.fromServerUrl("https://dingo.example.com")
        val proxyRelease = UpdateManifestVerifier.verifySignedManifest(
            publicKeyBase64 = pubB64,
            expectedAppId = "net.xvv.dingo.debug",
            installedVersionName = "1.6.5-debug",
            sourcePolicy = proxyPolicy,
            manifestBytes = manifest,
            signatureBytes = sig,
        )
        assertNotNull(proxyRelease)
        assertEquals(
            "https://dingo.example.com/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            proxyRelease!!.downloadUrl,
        )
    }

    @Test
    fun treatsNullJsonNotesAsNullNotLiteralNullString() {
        val (pubB64, seed) = UpdateSignatureVerifierTest.testKeyPair(0x12)
        val manifest = """
            {
              "id": "net.xvv.dingo",
              "version": "1.7.0",
              "notes": null,
              "platforms": {
                "android": {
                  "url": "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
                  "sha256": "$validSha"
                }
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sig = UpdateSignatureVerifierTest.signManifest(seed, manifest)

        val release = UpdateManifestVerifier.verifySignedManifest(
            publicKeyBase64 = pubB64,
            expectedAppId = "net.xvv.dingo",
            installedVersionName = "1.6.5",
            sourcePolicy = UpdateSourcePolicy.Direct,
            manifestBytes = manifest,
            signatureBytes = sig,
        )
        assertNotNull(release)
        assertNull(release!!.notes)
    }

    @Test
    fun returnsNullWhenVersionIsEqualOlderOrAndroidEntryAbsent() {
        val (pubB64, seed) = UpdateSignatureVerifierTest.testKeyPair(0x13)
        val sameVersionManifest = """
            {
              "id": "net.xvv.dingo",
              "version": "1.6.5",
              "platforms": {
                "android": {
                  "url": "https://github.com/xvvnet/dingo/releases/download/v1.6.5/Dingo-1.6.5-android-arm64-v8a.apk",
                  "sha256": "$validSha"
                }
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertNull(
            UpdateManifestVerifier.verifySignedManifest(
                publicKeyBase64 = pubB64,
                expectedAppId = "net.xvv.dingo",
                installedVersionName = "1.6.5",
                sourcePolicy = UpdateSourcePolicy.Direct,
                manifestBytes = sameVersionManifest,
                signatureBytes = UpdateSignatureVerifierTest.signManifest(seed, sameVersionManifest),
            ),
        )
        // Debug build 1.6.5-debug is treated as 1.6.5, not older than 1.6.5.
        assertNull(
            UpdateManifestVerifier.verifySignedManifest(
                publicKeyBase64 = pubB64,
                expectedAppId = "net.xvv.dingo.debug",
                installedVersionName = "1.6.5-debug",
                sourcePolicy = UpdateSourcePolicy.Direct,
                manifestBytes = sameVersionManifest,
                signatureBytes = UpdateSignatureVerifierTest.signManifest(seed, sameVersionManifest),
            ),
        )

        // Newer version without android platform entry.
        val desktopOnly = """
            {
              "id": "net.xvv.dingo",
              "version": "1.7.0",
              "platforms": {
                "windows-x86_64": {
                  "url": "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-windows-x86_64.zip",
                  "sha256": "$validSha"
                }
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertNull(
            UpdateManifestVerifier.verifySignedManifest(
                publicKeyBase64 = pubB64,
                expectedAppId = "net.xvv.dingo",
                installedVersionName = "1.6.5",
                sourcePolicy = UpdateSourcePolicy.Direct,
                manifestBytes = desktopOnly,
                signatureBytes = UpdateSignatureVerifierTest.signManifest(seed, desktopOnly),
            ),
        )
    }

    @Test
    fun rejectsWrongIdBadShaBadSizeBadUrlAndPrereleaseAndroidVersion() {
        val (pubB64, seed) = UpdateSignatureVerifierTest.testKeyPair(0x14)
        val cases = listOf(
            // Wrong app id
            """{"id":"com.evil.app","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"$validSha"}}}""",
            // Missing sha256
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk"}}}""",
            // Short sha256
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"abcd"}}}""",
            // Zero size
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"$validSha","size":0}}}""",
            // Oversized size
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"$validSha","size":999999999999}}}""",
            // Non-integer size
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"$validSha","size":"123"}}}""",
            // Pre-release Android version (not proxy-allowlisted vMAJOR.MINOR.PATCH)
            """{"id":"net.xvv.dingo","version":"1.7.0-rc.1","platforms":{"android":{"url":"https://github.com/xvvnet/dingo/releases/download/v1.7.0-rc.1/Dingo-1.7.0-rc.1-android-arm64-v8a.apk","sha256":"$validSha"}}}""",
            // Unofficial URL
            """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{"android":{"url":"https://evil.example/Dingo-1.7.0-android-arm64-v8a.apk","sha256":"$validSha"}}}""",
        )

        for (raw in cases) {
            val bytes = raw.toByteArray(StandardCharsets.UTF_8)
            val sig = UpdateSignatureVerifierTest.signManifest(seed, bytes)
            assertThrows("Expected rejection for manifest: $raw", UpdateException::class.java) {
                UpdateManifestVerifier.verifySignedManifest(
                    publicKeyBase64 = pubB64,
                    expectedAppId = "net.xvv.dingo",
                    installedVersionName = "1.6.5",
                    sourcePolicy = UpdateSourcePolicy.Direct,
                    manifestBytes = bytes,
                    signatureBytes = sig,
                )
            }
        }
    }
}
