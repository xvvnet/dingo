package net.xvv.dingo.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.io.File
import java.io.FileInputStream

/**
 * Result delivered by Android's [PackageInstaller] to [InstallResultReceiver].
 */
sealed class InstallCallbackEvent {
    data class PendingUserAction(val sessionId: Int, val confirmIntent: Intent?) : InstallCallbackEvent()
    data class Success(val sessionId: Int) : InstallCallbackEvent()
    data class Failure(
        val sessionId: Int,
        val status: Int,
        val message: String,
        val isPackageCorruptOrIncompatible: Boolean,
    ) : InstallCallbackEvent()
}

/**
 * Abstraction over Android's `PackageInstaller` and unknown-app-sources permission flow so
 * [UpdateEngine] can be thoroughly unit-tested on the JVM.
 */
interface ApkPackageInstaller {
    fun canRequestPackageInstalls(): Boolean
    fun openUnknownAppSourcesSettings(): Boolean
    fun startInstallSession(
        apkFile: File,
        expectedAppPackage: String,
        onSessionCreated: (sessionId: Int) -> Unit,
    ): Int
    fun abandonSession(sessionId: Int)
    fun launchUserConfirmation(confirmIntent: Intent?)
}

/**
 * Android [PackageInstaller]-backed installer for API 29..36.
 *
 * Uses `PackageInstaller.Session` streaming directly from app-private storage (no FileProvider or
 * shared storage needed), enforces explicit user confirmation, and routes session results to the
 * non-exported [InstallResultReceiver] via an explicit `PendingIntent`.
 */
class AndroidApkPackageInstaller(
    private val context: Context,
) : ApkPackageInstaller {

    override fun canRequestPackageInstalls(): Boolean {
        return try {
            context.packageManager.canRequestPackageInstalls()
        } catch (_: Exception) {
            false
        }
    }

    override fun openUnknownAppSourcesSettings(): Boolean {
        val intent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }

    override fun startInstallSession(
        apkFile: File,
        expectedAppPackage: String,
        onSessionCreated: (sessionId: Int) -> Unit,
    ): Int {
        val installer = context.packageManager.packageInstaller
        val apkSize = apkFile.length()
        if (apkSize <= 0L) {
            throw UpdateException("Staged APK file is empty.")
        }

        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(expectedAppPackage)
            setSize(apkSize)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }

        val sessionId = try {
            installer.createSession(params)
        } catch (e: Exception) {
            throw UpdateException("Failed to create Android installer session: ${e.message ?: "unknown error"}", e)
        }

        var committed = false
        try {
            onSessionCreated(sessionId)
            installer.openSession(sessionId).use { session ->
                FileInputStream(apkFile).use { input ->
                    session.openWrite("base.apk", 0L, apkSize).use { output ->
                        val buf = ByteArray(COPY_BUFFER_BYTES)
                        var copied = 0L
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            output.write(buf, 0, n)
                            copied += n.toLong()
                        }
                        if (copied != apkSize) {
                            throw UpdateException("Failed copying complete APK into installer session.")
                        }
                        session.fsync(output)
                    }
                }

                val callbackIntent = Intent(context, InstallResultReceiver::class.java).apply {
                    action = InstallResultReceiver.ACTION_INSTALL_RESULT
                    setPackage(context.packageName)
                    putExtra(InstallResultReceiver.EXTRA_EXPECTED_SESSION_ID, sessionId)
                }
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        PendingIntent.FLAG_MUTABLE
                    } else {
                        0
                    }
                val pendingIntent = PendingIntent.getBroadcast(context, sessionId, callbackIntent, flags)
                session.commit(pendingIntent.intentSender)
                committed = true
            }
            return sessionId
        } catch (e: UpdateCancelledException) {
            if (!committed) abandonSession(sessionId)
            throw e
        } catch (e: UpdateException) {
            if (!committed) abandonSession(sessionId)
            throw e
        } catch (e: Exception) {
            if (!committed) abandonSession(sessionId)
            throw UpdateException("Failed preparing Android update install: ${e.message ?: "unknown error"}", e)
        }
    }

    override fun abandonSession(sessionId: Int) {
        if (sessionId < 0) return
        try {
            context.packageManager.packageInstaller.abandonSession(sessionId)
        } catch (_: Exception) {
        }
    }

    override fun launchUserConfirmation(confirmIntent: Intent?) {
        if (confirmIntent == null) {
            throw UpdateException("System installer did not provide a confirmation dialog.")
        }
        val launch = Intent(confirmIntent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(launch)
        } catch (e: Exception) {
            throw UpdateException(
                "Unable to open system installation confirmation dialog: ${e.message ?: "unknown error"}",
                e,
            )
        }
    }

    companion object {
        private const val COPY_BUFFER_BYTES = 64 * 1024

        fun describeInstallFailure(status: Int, systemMessage: String?): Pair<String, Boolean> {
            val detail = systemMessage?.trim()?.takeIf { it.isNotEmpty() }
            return when (status) {
                PackageInstaller.STATUS_FAILURE_ABORTED ->
                    "Installation was cancelled." to false
                PackageInstaller.STATUS_FAILURE_STORAGE ->
                    "Not enough storage space to install the update." to false
                PackageInstaller.STATUS_FAILURE_CONFLICT ->
                    "Update conflicts with the installed package signature or state." to true
                PackageInstaller.STATUS_FAILURE_INCOMPATIBLE ->
                    "Update package is incompatible with this device." to true
                PackageInstaller.STATUS_FAILURE_INVALID ->
                    "Update package was rejected by Android as invalid." to true
                PackageInstaller.STATUS_FAILURE_BLOCKED ->
                    "Installation was blocked by system policy or device administrator." to false
                PackageInstaller.STATUS_FAILURE_TIMEOUT ->
                    "Installation timed out waiting for confirmation." to false
                else -> {
                    val base = "Android installation failed (status $status)."
                    val msg = if (detail != null) "$base $detail" else base
                    msg to false
                }
            }
        }
    }
}
