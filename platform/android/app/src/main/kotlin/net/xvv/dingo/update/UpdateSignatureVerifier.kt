package net.xvv.dingo.update

import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Verifies Ed25519 detached signatures over `latest.json` using the exact framing and trust
 * semantics of `nsh-updater` 0.10.0 (`b"nsh-updater-manifest\0" || manifest_bytes`).
 *
 * Uses BouncyCastle's RFC 8032 Ed25519 implementation so verification works identically from
 * Android 10 (API 29) through API 36 (system JCA Ed25519 is only available from API 33+).
 *
 * Strictness checks match `ed25519-dalek`'s `verify_strict`:
 * - Standard Base64 decoding with exact 32-byte public key and exact 64-byte signature.
 * - Full public key validation (`Ed25519.validatePublicKeyFull`), rejecting non-canonical
 *   encodings, invalid points, and small-order / weak keys.
 * - Signature `R` component validated against non-canonical encodings and small-order points
 *   (`Ed25519.validatePublicKeyFull`), and `S` strictly `< L` (enforced by `Ed25519.verify`).
 */
object UpdateSignatureVerifier {
    /** Domain separation prefix from `nsh-updater` 0.10.0 (`CONTEXT`). */
    private val MANIFEST_CONTEXT: ByteArray =
        "nsh-updater-manifest\u0000".toByteArray(StandardCharsets.US_ASCII)

    private const val PUBLIC_KEY_LENGTH = 32
    private const val SIGNATURE_LENGTH = 64

    /**
     * Decode and strictly validate a base64-encoded 32-byte Ed25519 public key.
     *
     * @throws UpdateException if the key is empty, malformed base64, wrong length, or weak/invalid.
     */
    fun decodePublicKey(publicKeyBase64: String): ByteArray {
        val trimmed = publicKeyBase64.trim()
        if (trimmed.isEmpty()) {
            throw UpdateException("Update signing public key is not configured.")
        }
        val decoded = decodeStrictBase64(trimmed, "Update signing public key")
        if (decoded.size != PUBLIC_KEY_LENGTH) {
            throw UpdateException("Update signing public key must decode to 32 bytes.")
        }
        if (!Ed25519.validatePublicKeyFull(decoded, 0)) {
            throw UpdateException("Update signing public key is invalid or weak.")
        }
        return decoded
    }

    /**
     * Verify `latest.json.sig` (UTF-8 standard base64 of 64-byte Ed25519 signature) against
     * `latest.json` raw bytes and the pinned `publicKeyBase64`.
     *
     * @throws UpdateException if the key, signature encoding, or cryptographic check fails.
     */
    fun verifyManifestSignature(
        publicKeyBase64: String,
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
    ) {
        val publicKey = decodePublicKey(publicKeyBase64)
        val sigText = try {
            String(signatureBytes, StandardCharsets.UTF_8).trim()
        } catch (e: Exception) {
            throw UpdateException("Update manifest signature is not valid UTF-8.", e)
        }
        if (sigText.isEmpty()) {
            throw UpdateException("Update manifest signature is empty.")
        }
        val rawSig = decodeStrictBase64(sigText, "Update manifest signature")
        if (rawSig.size != SIGNATURE_LENGTH) {
            throw UpdateException("Update manifest signature must decode to 64 bytes.")
        }
        // Reject small-order / non-canonical R to match ed25519-dalek::VerifyingKey::verify_strict.
        if (!Ed25519.validatePublicKeyFull(rawSig, 0)) {
            throw UpdateException("Update manifest signature does not match the official signing key.")
        }
        val framed = frameManifest(manifestBytes)
        val ok = Ed25519.verify(rawSig, 0, publicKey, 0, framed, 0, framed.size)
        if (!ok) {
            throw UpdateException("Update manifest signature does not match the official signing key.")
        }
    }

    internal fun frameManifest(manifestBytes: ByteArray): ByteArray {
        val out = ByteArray(MANIFEST_CONTEXT.size + manifestBytes.size)
        System.arraycopy(MANIFEST_CONTEXT, 0, out, 0, MANIFEST_CONTEXT.size)
        System.arraycopy(manifestBytes, 0, out, MANIFEST_CONTEXT.size, manifestBytes.size)
        return out
    }

    private fun decodeStrictBase64(text: String, label: String): ByteArray {
        // Reject whitespace/newlines inside the base64 payload; nsh-updater uses standard base64 on trimmed text.
        for (ch in text) {
            if (ch.isWhitespace()) {
                throw UpdateException("$label contains invalid whitespace.")
            }
        }
        return try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            throw UpdateException("$label is not valid base64.", e)
        }
    }
}
