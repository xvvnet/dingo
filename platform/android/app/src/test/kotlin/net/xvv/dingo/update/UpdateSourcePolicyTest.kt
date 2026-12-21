package net.xvv.dingo.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI

class UpdateSourcePolicyTest {

    @Test
    fun blankServerSelectsDirectGitHubFeed() {
        val policy = UpdateSourcePolicy.fromServerUrl("")
        assertTrue(policy is UpdateSourcePolicy.Direct)
        assertEquals(
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            policy.manifestUrl,
        )
        assertEquals(
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json.sig",
            policy.signatureUrl,
        )
    }

    @Test
    fun configuredServerSelectsProxyWithOptionalPrefixAndLoopbackHttp() {
        val https = UpdateSourcePolicy.fromServerUrl("https://dingo.example.com")
        assertTrue(https is UpdateSourcePolicy.Proxy)
        assertEquals("https://dingo.example.com/v1/updates/latest.json", https.manifestUrl)
        assertEquals("https://dingo.example.com/v1/updates/latest.json.sig", https.signatureUrl)

        val prefixed = UpdateSourcePolicy.fromServerUrl("https://example.com/dingo")
        assertEquals("https://example.com/dingo/v1/updates/latest.json", prefixed.manifestUrl)
        assertEquals("https://example.com/dingo/v1/updates/latest.json.sig", prefixed.signatureUrl)

        val loopback = UpdateSourcePolicy.fromServerUrl("http://127.0.0.1:8787")
        assertEquals("http://127.0.0.1:8787/v1/updates/latest.json", loopback.manifestUrl)
    }

    @Test
    fun invalidServerUrlsAreRejectedWithoutFallbackToGitHub() {
        for (bad in listOf(
            "http://example.com",
            "https://dingo.example.com/",
            "https://user:pass@dingo.example.com",
            "https://dingo.example.com?x=1",
            "https://dingo.example.com#frag",
            "ftp://dingo.example.com",
            "not a url",
            "https://dingo.example.com/a/../b",
        )) {
            assertThrows("Expected rejection for server URL: $bad", UpdateException::class.java) {
                UpdateSourcePolicy.fromServerUrl(bad)
            }
        }
    }

    @Test
    fun resolvesOfficialAndroidApkInDirectAndProxyModes() {
        val officialApk = "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk"

        val direct = UpdateSourcePolicy.fromServerUrl("")
        assertEquals(officialApk, direct.resolveAssetUrl("1.7.0", officialApk))

        val proxy = UpdateSourcePolicy.fromServerUrl("https://example.com/dingo")
        assertEquals(
            "https://example.com/dingo/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            proxy.resolveAssetUrl("1.7.0", officialApk),
        )
        // Direct proxy route on the configured server itself is also accepted.
        assertEquals(
            "https://example.com/dingo/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            proxy.resolveAssetUrl(
                "1.7.0",
                "https://example.com/dingo/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            ),
        )
    }

    @Test
    fun rejectsUnallowlistedAssetUrlsInBothModes() {
        val direct = UpdateSourcePolicy.fromServerUrl("")
        val proxy = UpdateSourcePolicy.fromServerUrl("https://dingo.example.com")

        val badUrls = listOf(
            // Wrong version in filename vs tag
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.6.9-android-arm64-v8a.apk",
            // Wrong tag vs manifest version
            "https://github.com/xvvnet/dingo/releases/download/v1.6.9/Dingo-1.6.9-android-arm64-v8a.apk",
            // Wrong architecture or extension
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-universal.apk",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk.sig",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-windows-x86_64.zip",
            // Wrong repo / host / scheme / port / credentials
            "https://github.com/evil/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "http://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "https://github.com:8443/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "https://user@github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "https://evil.example/Dingo-1.7.0-android-arm64-v8a.apk",
            // Encodings / query / fragment / traversal
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk?token=1",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk#x",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/%44ingo-1.7.0-android-arm64-v8a.apk",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/../v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "https://dingo.example.com/v1/login",
            "https://dingo.example.com/v1/updates/v1.7.0/other.apk",
            "https://other.example.com/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
        )

        for (url in badUrls) {
            assertThrows("Direct mode should refuse: $url", UpdateException::class.java) {
                direct.resolveAssetUrl("1.7.0", url)
            }
            assertThrows("Proxy mode should refuse: $url", UpdateException::class.java) {
                proxy.resolveAssetUrl("1.7.0", url)
            }
        }
    }

    @Test
    fun enforcesStrictRedirectAllowlists() {
        val direct = UpdateSourcePolicy.Direct
        val ghFrom = URI("https://github.com/xvvnet/dingo/releases/latest/download/latest.json")

        for (ok in listOf(
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/latest.json",
            "https://github.com/xvvnet/dingo/releases/download/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk",
            "https://objects.githubusercontent.com/bucket/asset?sig=1",
            "https://release-assets.githubusercontent.com/a/b",
            "https://github-releases.githubusercontent.com/c/d",
        )) {
            assertTrue("Direct should allow redirect to $ok", direct.isRedirectAllowed(ghFrom, URI(ok)))
        }
        for (bad in listOf(
            "http://github.com/xvvnet/dingo/releases/download/v1.7.0/latest.json",
            "https://github.com/evil/dingo/releases/download/v1.7.0/latest.json",
            "https://github.com/login",
            "https://evil.example/asset.apk",
            "https://user:pw@objects.githubusercontent.com/a",
            "https://objects.githubusercontent.com:8443/a",
            "file:///etc/passwd",
        )) {
            assertFalse("Direct should refuse redirect to $bad", direct.isRedirectAllowed(ghFrom, URI(bad)))
        }

        val proxy = UpdateSourcePolicy.fromServerUrl("https://example.com/dingo")
        val proxyFrom = URI("https://example.com/dingo/v1/updates/latest.json")
        assertTrue(
            proxy.isRedirectAllowed(
                proxyFrom,
                URI("https://example.com/dingo/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk"),
            ),
        )
        for (bad in listOf(
            "https://example.com/dingo/v1/login",
            "https://example.com/v1/updates/latest.json",
            "https://example.com/other/v1/updates/latest.json",
            "http://example.com/dingo/v1/updates/latest.json",
            "https://evil.example/dingo/v1/updates/latest.json",
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            "https://objects.githubusercontent.com/a",
            "https://example.com:8443/dingo/v1/updates/latest.json",
            "https://u:p@example.com/dingo/v1/updates/latest.json",
        )) {
            assertFalse("Proxy should refuse redirect to $bad", proxy.isRedirectAllowed(proxyFrom, URI(bad)))
        }
    }
}
