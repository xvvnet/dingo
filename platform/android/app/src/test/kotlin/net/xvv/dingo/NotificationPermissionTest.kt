package net.xvv.dingo

import android.os.Build
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationPermissionTest {
    private val ask = NotificationPermission.Companion::shouldAsk

    @Test
    fun theDialogIsShownOnceOnAndroid13WithoutThePermission() {
        assertTrue(ask(Build.VERSION_CODES.TIRAMISU, false, false))
        assertTrue(ask(Build.VERSION_CODES.TIRAMISU + 1, false, false))
    }

    @Test
    fun aDeniedAnswerIsNeverAskedAgain() {
        // The user said no once: only the system settings page (opened by the user's own press) can change that.
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU, false, true))
        assertFalse(ask(Build.VERSION_CODES.BAKLAVA, false, true))
    }

    @Test
    fun noDialogWhenGrantedOrBeforeAndroid13() {
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU, true, false))
        assertFalse(ask(Build.VERSION_CODES.TIRAMISU - 1, false, false))
        assertFalse(ask(29, false, false))
    }
}
