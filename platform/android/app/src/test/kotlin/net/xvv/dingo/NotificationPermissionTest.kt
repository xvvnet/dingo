package net.xvv.dingo

import android.os.Build
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationPermissionTest {
    private var handled = false

    private fun ask(sdk: Int, granted: Boolean): Boolean =
        NotificationPermission.consumeRequest(sdk, granted, handled) { handled = true }

    @Test
    fun theDialogIsShownOnceOnAndroid13WithoutThePermission() {
        assertTrue(ask(Build.VERSION_CODES.TIRAMISU, false))
        assertTrue(handled)
    }

    @Test
    fun aDeniedAnswerIsNeverAskedAgain() {
        handled = true
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU, false))
        assertFalse(ask(Build.VERSION_CODES.BAKLAVA, false))
    }

    @Test
    fun turningOffPreGrantedNotificationsDoesNotTriggerADialog() {
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU, true))
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU, false))
    }

    @Test
    fun olderAndroidDoesNotConsumeTheFirstRequestAfterUpgrade() {
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU - 1, false))
        assertFalse(ask(29, true))
        assertTrue(ask(Build.VERSION_CODES.BAKLAVA, false))
    }
}
