package dev.silobox;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.util.Map;

/** Runs a script as an application does, which is not as a terminal of adb does. Only for tests. */
public class Test extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Usb.serve(this);
        run(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        run(intent);
    }

    private void run(Intent intent) {
        File folder = getFilesDir();
        new Thread(() -> {
            String code;
            try {
                ProcessBuilder script = new ProcessBuilder("/system/bin/sh", intent.getStringExtra("script"));
                Map<String, String> environment = script.environment();
                environment.put("s", getApplicationInfo().nativeLibraryDir + "/libsilobox.so");
                environment.put("HOME", folder.getPath());
                environment.put("XDG_DATA_HOME", new File(folder, "test").getPath());
                environment.put("XDG_RUNTIME_DIR", getCacheDir().getPath());
                environment.put("TMPDIR", getCacheDir().getPath());
                script.directory(folder).redirectErrorStream(true).redirectOutput(new File(folder, "out"));
                code = "" + script.start().waitFor();
            } catch (IOException | InterruptedException error) {
                code = error.toString();
            }
            try (FileWriter done = new FileWriter(new File(folder, "done"))) {
                done.write(code + "\n");
            } catch (IOException error) {
                throw new IllegalStateException(error);
            }
        }).start();
    }
}
