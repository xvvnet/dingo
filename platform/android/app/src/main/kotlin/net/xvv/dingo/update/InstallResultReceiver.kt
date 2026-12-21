package net.xvv.dingo.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build

/**
 * Private (`android:exported="false"`) broadcast receiver for `PackageInstaller.Session.commit()`
 * status callbacks.
 *
 * Handles `STATUS_PENDING_USER_ACTION` (launches the system install consent prompt),
 * `STATUS_SUCCESS`, and all `STATUS_FAILURE*` results by routing them into [ApkUpdates].
 */
class InstallResultReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent == null || intent.action != ACTION_INSTALL_RESULT) {
            return
        }
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val sessionId = intent.getIntExtra(
            PackageInstaller.EXTRA_SESSION_ID,
            intent.getIntExtra(EXTRA_EXPECTED_SESSION_ID, -1),
        )
        if (sessionId < 0) {
            return
        }

        val event = when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = extractConfirmIntent(intent)
                if (confirmIntent != null) {
                    InstallCallbackEvent.PendingUserAction(sessionId, confirmIntent)
                } else {
                    InstallCallbackEvent.Failure(
                        sessionId = sessionId,
                        status = PackageInstaller.STATUS_FAILURE,
                        message = "System installer did not provide a confirmation dialog.",
                        isPackageCorruptOrIncompatible = false,
                        code = UpdateErrorCode.CONFIRM_MISSING,
                    )
                }
            }
            PackageInstaller.STATUS_SUCCESS -> InstallCallbackEvent.Success(sessionId)
            else -> {
                val sysMsg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                val failure = AndroidApkPackageInstaller.describeInstallFailure(status, sysMsg)
                InstallCallbackEvent.Failure(
                    sessionId = sessionId,
                    status = status,
                    message = failure.message,
                    isPackageCorruptOrIncompatible = failure.isPackageCorruptOrIncompatible,
                    code = failure.code,
                )
            }
        }

        ApkUpdates.onInstallEvent(event)
    }

    @Suppress("DEPRECATION")
    private fun extractConfirmIntent(intent: Intent): Intent? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
        } else {
            intent.getParcelableExtra(Intent.EXTRA_INTENT)
        }
    }

    companion object {
        const val ACTION_INSTALL_RESULT = "net.xvv.dingo.update.ACTION_INSTALL_RESULT"
        const val EXTRA_EXPECTED_SESSION_ID = "net.xvv.dingo.update.EXTRA_EXPECTED_SESSION_ID"
    }
}
