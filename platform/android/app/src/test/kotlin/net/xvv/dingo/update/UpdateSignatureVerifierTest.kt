package net.xvv.dingo.update

import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class UpdateSignatureVerifierTest {

    @Test
    fun verifiesValidNshUpdaterManifestSignature() {
        val (pubB64, seed) = testKeyPair(0x01)
        val manifest = """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{}}""".toByteArray(StandardCharsets.UTF_8)
        val sigBytes = signManifest(seed, manifest)

        // Must verify cleanly without throwing.
        UpdateSignatureVerifier.verifyManifestSignature(pubB64, manifest, sigBytes)
        // Leading/trailing whitespace in base64 text (e.g. trailing newline in .sig) is trimmed per nsh-updater.
        val sigWithNewline = (String(sigBytes, StandardCharsets.UTF_8) + "\n").toByteArray(StandardCharsets.UTF_8)
        UpdateSignatureVerifier.verifyManifestSignature(pubB64, manifest, sigWithNewline)
    }

    @Test
    fun rejectsUnframedSignatureWithoutNshDomainContext() {
        val (pubB64, seed) = testKeyPair(0x02)
        val manifest = """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{}}""".toByteArray(StandardCharsets.UTF_8)

        // Sign raw manifest bytes without "nsh-updater-manifest\0" prefix.
        val rawSig = ByteArray(Ed25519.SIGNATURE_SIZE)
        Ed25519.sign(seed, 0, manifest, 0, manifest.size, rawSig, 0)
        val rawSigB64 = Base64.getEncoder().encodeToString(rawSig).toByteArray(StandardCharsets.UTF_8)

        assertThrows(UpdateException::class.java) {
            UpdateSignatureVerifier.verifyManifestSignature(pubB64, manifest, rawSigB64)
        }
    }

    @Test
    fun rejectsTamperedManifestOrWrongKey() {
        val (pubB64, seed) = testKeyPair(0x03)
        val (otherPubB64, _) = testKeyPair(0x04)
        val manifest = """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{}}""".toByteArray(StandardCharsets.UTF_8)
        val sigBytes = signManifest(seed, manifest)

        // Single byte changed in manifest.
        val tampered = manifest.copyOf()
        tampered[tampered.size - 2] = ' '.code.toByte()
        assertThrows(UpdateException::class.java) {
            UpdateSignatureVerifier.verifyManifestSignature(pubB64, tampered, sigBytes)
        }

        // Trailing newline appended to manifest changes signed bytes.
        val withNewline = manifest + "\n".toByteArray(StandardCharsets.UTF_8)
        assertThrows(UpdateException::class.java) {
            UpdateSignatureVerifier.verifyManifestSignature(pubB64, withNewline, sigBytes)
        }

        // Wrong signing key.
        assertThrows(UpdateException::class.java) {
            UpdateSignatureVerifier.verifyManifestSignature(otherPubB64, manifest, sigBytes)
        }
    }

    @Test
    fun rejectsEmptyMalformedWrongLengthAndWeakPublicKeys() {
        val zeroKey = Base64.getEncoder().encodeToString(ByteArray(32))
        val identityPoint = ByteArray(32).also { it[0] = 0x01 }
        val identityKey = Base64.getEncoder().encodeToString(identityPoint)
        val shortKey = Base64.getEncoder().encodeToString(ByteArray(31))
        val longKey = Base64.getEncoder().encodeToString(ByteArray(33))

        for (badKey in listOf("", "   ", "not!valid!base64", shortKey, longKey, zeroKey, identityKey)) {
            assertThrows("Expected rejection for key: $badKey", UpdateException::class.java) {
                UpdateSignatureVerifier.decodePublicKey(badKey)
            }
        }
    }

    @Test
    fun rejectsMalformedWrongLengthAndSmallOrderRSignatures() {
        val (pubB64, _) = testKeyPair(0x05)
        val manifest = """{"id":"net.xvv.dingo","version":"1.7.0","platforms":{}}""".toByteArray(StandardCharsets.UTF_8)

        val shortSig = Base64.getEncoder().encodeToString(ByteArray(63)).toByteArray(StandardCharsets.UTF_8)
        val longSig = Base64.getEncoder().encodeToString(ByteArray(65)).toByteArray(StandardCharsets.UTF_8)
        val zeroRSig = Base64.getEncoder().encodeToString(ByteArray(64)).toByteArray(StandardCharsets.UTF_8)
        val identityRSig = ByteArray(64).also { it[0] = 0x01 }.let {
            Base64.getEncoder().encodeToString(it).toByteArray(StandardCharsets.UTF_8)
        }

        for (badSig in listOf(
            ByteArray(0),
            "   ".toByteArray(StandardCharsets.UTF_8),
            "not-base64!!!".toByteArray(StandardCharsets.UTF_8),
            shortSig,
            longSig,
            zeroRSig,
            identityRSig,
        )) {
            assertThrows(UpdateException::class.java) {
                UpdateSignatureVerifier.verifyManifestSignature(pubB64, manifest, badSig)
            }
        }
    }

    @Test
    fun matchesNshUpdaterTestKeyDerivationVector() {
        // Matches nsh-updater 0.10.0 lib.rs tests::SECRET = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" (32 x 0x01).
        val (pubB64, seed) = testKeyPair(0x01)
        val pubBytes = UpdateSignatureVerifier.decodePublicKey(pubB64)
        assertEquals(32, pubBytes.size)
        val msg = "test-manifest".toByteArray(StandardCharsets.UTF_8)
        val framed = UpdateSignatureVerifier.frameManifest(msg)
        assertTrue(String(framed, 0, 21, StandardCharsets.US_ASCII) == "nsh-updater-manifest\u0000")
        val sig = signManifest(seed, msg)
        UpdateSignatureVerifier.verifyManifestSignature(pubB64, msg, sig)
    }

    companion object {
        fun testKeyPair(fillByte: Int): Pair<String, ByteArray> {
            val seed = ByteArray(Ed25519.SECRET_KEY_SIZE) { fillByte.toByte() }
            val pub = ByteArray(Ed25519.PUBLIC_KEY_SIZE)
            Ed25519.generatePublicKey(seed, 0, pub, 0)
            return Base64.getEncoder().encodeToString(pub) to seed
        }

        fun signManifest(seed: ByteArray, manifestBytes: ByteArray): ByteArray {
            val framed = UpdateSignatureVerifier.frameManifest(manifestBytes)
            val sig = ByteArray(Ed25519.SIGNATURE_SIZE)
            Ed25519.sign(seed, 0, framed, 0, framed.size, sig, 0)
            return Base64.getEncoder().encodeToString(sig).toByteArray(StandardCharsets.UTF_8)
        }
    }
}
