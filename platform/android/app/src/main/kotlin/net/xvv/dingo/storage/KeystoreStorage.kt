package net.xvv.dingo.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore-backed encrypted secret storage for Dingo (`device-token`, `verified-config`).
 *
 * - Uses a non-exportable AES-256-GCM key stored in `AndroidKeyStore`.
 * - Binds each ciphertext via GCM AAD to `(service, account)` so blobs cannot be transplanted
 *   across scopes, bundle IDs, or secret types.
 * - Stores sealed blobs exclusively inside app-private `noBackupFilesDir/dingo-secrets` so Android
 *   cloud backup never copies device-bound ciphertexts and plaintext secrets never touch disk.
 * - Never logs keys, account names, or secret payloads.
 */
object KeystoreStorage {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "net.xvv.dingo.keystore.aes256gcm.v1"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val FORMAT_VERSION: Byte = 1
    private const val GCM_TAG_BITS = 128
    private const val MAX_ITEM_BYTES = 8 * 1024 * 1024
    private const val MAX_BLOB_OVERHEAD = 64

    private val lock = Any()

    @Volatile
    private var secretsDir: File? = null

    @JvmStatic
    fun init(context: Context) {
        synchronized(lock) {
            val appCtx = context.applicationContext ?: context
            val base = appCtx.noBackupFilesDir ?: appCtx.filesDir
            val dir = File(base, "dingo-secrets")
            if (!dir.exists() && !dir.mkdirs()) {
                throw IOException("Failed to create private secret storage directory.")
            }
            secretsDir = dir
        }
    }

    @JvmStatic
    fun getItem(service: String, account: String): ByteArray? {
        synchronized(lock) {
            val file = itemFile(service, account)
            if (!file.exists()) {
                return null
            }
            ensureRegularInsideDir(file)
            val length = file.length()
            if (length <= 2L || length > (MAX_ITEM_BYTES + MAX_BLOB_OVERHEAD).toLong()) {
                throw IOException("Stored secret exceeds the maximum allowed size.")
            }
            val blob = file.readBytes()
            if (blob.size < 1 + 1 + 12 + 16) {
                throw IOException("Stored secret blob is truncated.")
            }
            if (blob[0] != FORMAT_VERSION) {
                throw IOException("Stored secret uses an unsupported format version.")
            }
            val ivLen = blob[1].toInt() and 0xFF
            if (ivLen != 12 || blob.size <= 2 + ivLen) {
                throw IOException("Stored secret blob has an invalid IV.")
            }
            val iv = blob.copyOfRange(2, 2 + ivLen)
            val ciphertext = blob.copyOfRange(2 + ivLen, blob.size)
            val key = getExistingKey()
                ?: throw IOException("Android Keystore key is unavailable for decrypting stored secret.")
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aadBytes(service, account))
            val plaintext = cipher.doFinal(ciphertext)
            if (plaintext.size > MAX_ITEM_BYTES) {
                plaintext.fill(0)
                throw IOException("Stored secret exceeds the maximum allowed size.")
            }
            return plaintext
        }
    }

    @JvmStatic
    fun setItem(service: String, account: String, value: ByteArray) {
        if (value.size > MAX_ITEM_BYTES) {
            throw IOException("Stored secret exceeds the maximum allowed size.")
        }
        synchronized(lock) {
            val dir = requireSecretsDir()
            val target = itemFile(service, account)
            if (target.exists()) {
                ensureRegularInsideDir(target)
            }
            val key = getOrCreateKey()
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(aadBytes(service, account))
            val iv = cipher.iv
            if (iv == null || iv.size != 12) {
                throw IOException("Android Keystore produced an unexpected GCM IV.")
            }
            val ciphertext = cipher.doFinal(value)
            val blob = ByteArray(2 + iv.size + ciphertext.size)
            blob[0] = FORMAT_VERSION
            blob[1] = iv.size.toByte()
            System.arraycopy(iv, 0, blob, 2, iv.size)
            System.arraycopy(ciphertext, 0, blob, 2 + iv.size, ciphertext.size)

            val tmp = File.createTempFile(".secret-", ".tmp", dir)
            try {
                FileOutputStream(tmp).use { fos ->
                    fos.write(blob)
                    fos.fd.sync()
                }
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (e: IOException) {
                // Fallback if the filesystem rejects ATOMIC_MOVE on an existing target.
                if (tmp.exists()) {
                    try {
                        Files.move(
                            tmp.toPath(),
                            target.toPath(),
                            StandardCopyOption.REPLACE_EXISTING,
                        )
                    } catch (e2: IOException) {
                        tmp.delete()
                        throw e2
                    }
                } else {
                    throw e
                }
            } finally {
                if (tmp.exists()) {
                    tmp.delete()
                }
            }
        }
    }

    @JvmStatic
    fun deleteItem(service: String, account: String) {
        synchronized(lock) {
            val file = itemFile(service, account)
            if (!file.exists()) {
                return
            }
            ensureRegularInsideDir(file)
            if (!file.delete() && file.exists()) {
                throw IOException("Failed to delete stored secret.")
            }
        }
    }

    private fun requireSecretsDir(): File {
        val dir = secretsDir
            ?: throw IllegalStateException("Android Keystore storage is not initialized.")
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("Failed to create private secret storage directory.")
        }
        return dir
    }

    private fun itemFile(service: String, account: String): File {
        val dir = requireSecretsDir()
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("dingo-secret-file-v1\u0000".toByteArray(StandardCharsets.UTF_8))
        digest.update(service.toByteArray(StandardCharsets.UTF_8))
        digest.update(0)
        digest.update(account.toByteArray(StandardCharsets.UTF_8))
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        return File(dir, "$hex.bin")
    }

    private fun ensureRegularInsideDir(file: File) {
        val dirPath = requireSecretsDir().canonicalFile.toPath()
        val filePath = file.toPath()
        if (Files.isSymbolicLink(filePath) || !Files.isRegularFile(filePath)) {
            throw IOException("Stored secret must be a regular file.")
        }
        val canonical = file.canonicalFile.toPath()
        if (!canonical.startsWith(dirPath)) {
            throw IOException("Stored secret path escapes private directory.")
        }
    }

    private fun aadBytes(service: String, account: String): ByteArray {
        return "dingo-keystore-v1\u0000$service\u0000$account".toByteArray(StandardCharsets.UTF_8)
    }

    private fun getExistingKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
        ks.load(null)
        val entry = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry ?: return null
        return entry.secretKey
    }

    private fun getOrCreateKey(): SecretKey {
        getExistingKey()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }
}
