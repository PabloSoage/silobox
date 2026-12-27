package dev.silobox.hello;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

/** Counts how many times its button is pressed. */
public class Main extends Activity {
    private int times = 0;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        TextView text = new TextView(this);
        text.setText("Hello from an APK");
        text.setTextSize(30);
        all.addView(text);
        Button button = new Button(this);
        button.setText("Count");
        // Not a lambda, that not all the tools know.
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                text.setText("Pressed " + ++times);
                Log.i("hello", "pressed " + times);
            }
        });
        all.addView(button);
        setContentView(all);
        try (FileWriter file = new FileWriter(new File(getFilesDir(), "kept"))) {
            file.write("kept");
        } catch (IOException e) {
            Log.e("hello", "its folder", e);
        }
        try {
            System.loadLibrary("hello");
            Log.i("hello", "its library says " + bits());
        } catch (UnsatisfiedLinkError e) {
            Log.i("hello", "without a library");
        }
        Log.i("hello", "started");
    }

    /** How many bits its library is of. */
    private static native int bits();
}
