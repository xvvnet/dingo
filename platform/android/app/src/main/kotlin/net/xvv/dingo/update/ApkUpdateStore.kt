package net.xvv.dingo.update

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Manages the app-private staging directory (`<filesDir>/updates`) where the verified triple
 * (`latest.json`, `latest.json.sig`, `update.apk`) is stored before handing off to
 * `PackageInstaller`.
 *
 * Security invariants:
 * - Always resides strictly inside app-private storage (never shared/external storage, no
 *   FileProvider needed because `PackageInstaller.Session` streams bytes directly from the app).
 * - Rejects symlinks on the staging directory and all staged files.
 * - Uses temp files + atomic move so partially downloaded or partially written files are never
 *   treated as staged.
 */
class ApkUpdateStore(
    val stagingDir: File,
) {
    val manifestFile: File get() = File(stagingDir, STAGED_MANIFEST_NAME)
    val signatureFile: File get() = File(stagingDir, STAGED_SIGNATURE_NAME)
    val apkFile: File get() = File(stagingDir, STAGED_APK_NAME)
    val partFile: File get() = File(stagingDir, STAGED_PART_NAME)

    fun prepareDir() {
        val path = stagingDir.toPath()
        if (Files.exists(path)) {
            if (Files.isSymbolicLink(path) || !Files.isDirectory(path)) {
                throw UpdateException("Update staging directory is invalid.")
            }
        } else {
            if (!stagingDir.mkdirs() && !stagingDir.isDirectory) {
                throw UpdateException("Failed to create update staging directory.")
            }
            if (Files.isSymbolicLink(path)) {
                throw UpdateException("Update staging directory must not be a symbolic link.")
            }
        }
    }

    fun clearAll() {
        if (!stagingDir.exists()) return
        for (name in listOf(
            STAGED_APK_NAME,
            STAGED_PART_NAME,
            STAGED_MANIFEST_NAME,
            STAGED_SIGNATURE_NAME,
        )) {
            deleteQuietly(File(stagingDir, name))
        }
        stagingDir.listFiles()?.forEach { child ->
            if (child.name.endsWith(".tmp") || child.name.endsWith(".part")) {
                deleteQuietly(child)
            }
        }
    }

    fun clearPartial() {
        deleteQuietly(partFile)
    }

    fun readStagedBytes(file: File, maxBytes: Long): ByteArray? {
        val path = file.toPath()
        if (!Files.exists(path)) return null
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path)) {
            throw UpdateException("Staged update file '${file.name}' is not a regular file.")
        }
        val len = file.length()
        if (len < 0L || len > maxBytes) {
            throw UpdateException("Staged update file '${file.name}' exceeds maximum allowed size.")
        }
        return Files.readAllBytes(path)
    }

    fun writeAtomic(target: File, bytes: ByteArray) {
        prepareDir()
        val tmp = File(stagingDir, "${target.name}.tmp")
        deleteQuietly(tmp)
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            moveAtomically(tmp, target)
        } catch (e: Exception) {
            deleteQuietly(tmp)
            throw UpdateException("Failed to stage update file '${target.name}'.", e)
        }
    }

    fun commitPartToApk() {
        moveAtomically(partFile, apkFile)
    }

    private fun moveAtomically(source: File, target: File) {
        val srcPath = source.toPath()
        val dstPath = target.toPath()
        if (Files.isSymbolicLink(srcPath) || !Files.isRegularFile(srcPath)) {
            throw UpdateException("Temporary update file '${source.name}' is invalid.")
        }
        try {
            Files.move(
                srcPath,
                dstPath,
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: Exception) {
            Files.move(srcPath, dstPath, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun deleteQuietly(file: File) {
        try {
            Files.deleteIfExists(file.toPath())
        } catch (_: Exception) {
        }
    }

    companion object {
        const val STAGED_MANIFEST_NAME = "latest.json"
        const val STAGED_SIGNATURE_NAME = "latest.json.sig"
        const val STAGED_APK_NAME = "update.apk"
        const val STAGED_PART_NAME = "update.apk.part"
    }
}
