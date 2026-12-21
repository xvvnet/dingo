package com.longbridge.nsh;

import android.app.Activity;
import android.content.MutableContextWrapper;

/**
 * Dingo is an app on its own, not a module embedded in someone else's app. NSH 0.10.0's own activities
 * ({@code AppActivity}, {@code DevActivity}) set that up through package-private hooks of {@link NshView}; this
 * class, in NSH's package, makes the same calls for {@code net.xvv.dingo.MainActivity}. NSH is pinned to
 * {@code =0.10.0} (nsh.json, Cargo.lock), so the hooks cannot change under it.
 */
public final class DingoNsh {
    private DingoNsh() {}

    /**
     * Makes the activity's window edge to edge and creates the NSH view with the limits of a standalone app and
     * ownership of the system bars, exactly as {@code AppActivity.onCreate} does. UI thread.
     */
    public static NshView create(Activity activity) {
        DevActivity.edgeToEdge(activity);
        NshView view = new NshView(new MutableContextWrapper(activity));
        view.useStandaloneLimits();
        view.ownSystemBars();
        return view;
    }

    /** As {@code AppActivity.onConfigurationChanged}: dark or light system bar icons follow the new appearance. */
    public static void configurationChanged(Activity activity, NshView view) {
        DevActivity.systemBars(activity);
        view.mounter().applySystemBars();
    }
}
