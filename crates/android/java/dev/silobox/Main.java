package dev.silobox;

import android.Manifest;
import android.app.NativeActivity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.util.Log;
import android.view.WindowInsets;
import android.widget.Toast;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/** The window, which is all in Rust. This only asks Android what Rust cannot. */
public class Main extends NativeActivity {
    static {
        System.loadLibrary("silobox_android");
    }

    private static final int CHOOSE = 1;

    /** Says how much of the window is covered. */
    private static native void cover(int left, int top, int right, int bottom);

    /** Gives the window a program, for it to ask whether to run it. */
    private static native void offer(String path);

    /** Asks for a file. The window calls it from its own thread. */
    void choose() {
        runOnUiThread(() -> {
            Intent ask = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(ask.setType("*/*"), CHOOSE);
        });
    }

    /** Gives the other applications what a program has copied. */
    void copy(String text) {
        runOnUiThread(() -> {
            try {
                getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("silobox", text));
            } catch (RuntimeException error) {
                // Android only takes about a megabyte.
                Log.w("silobox", "the text cannot be copied", error);
            }
        });
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request == CHOOSE && result == RESULT_OK && data != null) {
            take(data.getData());
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        hear(intent);
    }

    /** Other applications can give it programs. */
    private void hear(Intent intent) {
        if (Intent.ACTION_VIEW.equals(intent.getAction())) {
            take(intent.getData());
        } else if (Intent.ACTION_SEND.equals(intent.getAction())) {
            take(intent.getParcelableExtra(Intent.EXTRA_STREAM));
        }
    }

    /** Copies it to a folder of its own, as containers only see files. */
    private void take(Uri from) {
        // Not a file of this application, that another could name for it to be read.
        if (from == null || !"content".equals(from.getScheme())) {
            return;
        }
        new Thread(() -> {
            String name = "program";
            try (Cursor about = getContentResolver()
                    .query(from, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (about != null && about.moveToFirst() && about.getString(0) != null) {
                    name = about.getString(0);
                }
            } catch (RuntimeException error) {
                Log.w("silobox", "a file without a name", error);
            }
            // Whoever gives it chooses the name: it must not be able to choose the place.
            name = name.replaceAll("[^\\p{L}\\p{N}._ -]", "_").replaceAll("^[. -]+", "");
            if (name.isEmpty()) {
                name = "program";
            } else if (name.length() > 60) {
                name = name.substring(name.length() - 60);
            }
            File folder = new File(new File(getFilesDir(), "programs"), name + ".d");
            File to = new File(folder, name);
            try (InputStream in = getContentResolver().openInputStream(from)) {
                Files.createDirectories(folder.toPath());
                Files.copy(in, to.toPath(), StandardCopyOption.REPLACE_EXISTING);
                offer(to.getPath());
            } catch (IOException | RuntimeException error) {
                Log.e("silobox", "the program cannot be read", error);
                String why = "It cannot be read: " + error.getMessage();
                runOnUiThread(() -> Toast.makeText(this, why, Toast.LENGTH_LONG).show());
            }
        }).start();
    }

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
        // Not again when Android makes the window another time.
        if (state == null) {
            hear(getIntent());
        }
    }
}
