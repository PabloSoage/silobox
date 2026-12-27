package dev.silobox;

import android.Manifest;
import android.app.NativeActivity;
import android.content.Intent;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.view.WindowInsets;

/** The window, which is all in Rust. This only asks Android what Rust cannot. */
public class Main extends NativeActivity {
    static {
        System.loadLibrary("silobox_android");
    }

    /** Says how much of the window is covered. */
    private static native void cover(int left, int top, int right, int bottom);

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
        }
        getWindow().setDecorFitsSystemWindows(false);
        getWindow().getDecorView().setOnApplyWindowInsetsListener((view, insets) -> {
            Insets covered = insets.getInsets(WindowInsets.Type.systemBars()
                    | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            cover(covered.left, covered.top, covered.right, covered.bottom);
            return insets;
        });
        // So that Android does not end the containers.
        startForegroundService(new Intent(this, Keep.class));
    }
}
