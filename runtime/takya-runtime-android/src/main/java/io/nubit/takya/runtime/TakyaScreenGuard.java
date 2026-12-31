package io.nubit.takya.runtime;

import android.app.Activity;
import android.os.Build;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;

/**
 * Opt-in helpers for overlay / tapjacking and screen-capture hardening.
 *
 * <p>{@link Window#setHideOverlayWindows(boolean)} (API 31+) needs
 * {@code android.permission.HIDE_OVERLAY_WINDOWS} in the host manifest. Takya does
 * not declare that permission: the host app opts in. {@code QUERY_ALL_PACKAGES} is
 * not required.
 */
public final class TakyaScreenGuard {
    public interface ScreenCaptureListener {
        void onScreenCaptured();
    }

    private static volatile int lastTouchFlags;
    private static volatile boolean screenCaptured;

    private TakyaScreenGuard() {}

    /** Drop obscured or partially obscured touches on a sensitive view. */
    public static void protectView(View view) {
        if (view == null) {
            return;
        }
        try {
            view.setFilterTouchesWhenObscured(true);
        } catch (Throwable ignored) {
            // Helpers must never crash the host.
        }
    }

    /**
     * Apply {@code FLAG_SECURE} and, on API 31+, hide overlay windows when the host
     * holds {@code android.permission.HIDE_OVERLAY_WINDOWS}.
     */
    public static void protectWindow(Window window) {
        if (window == null) {
            return;
        }
        try {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            if (Build.VERSION.SDK_INT >= 31) {
                window.setHideOverlayWindows(true);
            }
        } catch (Throwable ignored) {
            // Missing permission or OEM stubs must not crash report_only hosts.
        }
    }

    /** {@code FLAG_SECURE} plus overlay hiding on the activity window. */
    public static void protectActivity(Activity activity) {
        if (activity == null) {
            return;
        }
        protectWindow(activity.getWindow());
        View decor = activity.getWindow() != null ? activity.getWindow().getDecorView() : null;
        protectView(decor);
    }

    /** Mark a view as accessibility-data-sensitive on API 34+. No-op below that. */
    public static void markAccessibilityDataSensitive(View view) {
        if (view == null || Build.VERSION.SDK_INT < 34) {
            return;
        }
        try {
            view.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        } catch (Throwable ignored) {
            // OEM stubs must not crash the host.
        }
    }

    public static boolean isObscuredTouch(MotionEvent event) {
        if (event == null) {
            return false;
        }
        return TakyaScreenSignals.overlayBitsFromFlags(event.getFlags()) != 0;
    }

    /** Record the latest touch so {@link TakyaIntegrity#check} can report overlay findings. */
    public static void observeTouch(MotionEvent event) {
        if (event == null) {
            return;
        }
        lastTouchFlags = event.getFlags();
    }

    static int lastTouchFlags() {
        return lastTouchFlags;
    }

    static boolean screenCaptured() {
        return screenCaptured;
    }

    static void markScreenCaptured() {
        screenCaptured = true;
    }

    /**
     * Register {@code Activity.ScreenCaptureCallback} on API 34+. Returns a handle
     * that unregisters the callback, or {@code null} when the API is unavailable.
     */
    public static AutoCloseable registerScreenCaptureCallback(
            final Activity activity, final ScreenCaptureListener listener) {
        if (activity == null || Build.VERSION.SDK_INT < 34) {
            return null;
        }
        try {
            final Activity.ScreenCaptureCallback callback =
                    new Activity.ScreenCaptureCallback() {
                        @Override
                        public void onScreenCaptured() {
                            markScreenCaptured();
                            if (listener != null) {
                                listener.onScreenCaptured();
                            }
                        }
                    };
            activity.registerScreenCaptureCallback(activity.getMainExecutor(), callback);
            return new AutoCloseable() {
                @Override
                public void close() {
                    try {
                        activity.unregisterScreenCaptureCallback(callback);
                    } catch (Throwable ignored) {
                        // ignore
                    }
                }
            };
        } catch (Throwable ignored) {
            return null;
        }
    }
}
