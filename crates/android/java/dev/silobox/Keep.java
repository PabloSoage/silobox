package dev.silobox;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import java.io.File;

/** While it is there, Android lets the containers go on with the window out of sight. */
public class Keep extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(
                new NotificationChannel("keep", "Containers", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open =
                PendingIntent.getActivity(this, 0, new Intent(this, Main.class), PendingIntent.FLAG_IMMUTABLE);
        Notification notification =
                new Notification.Builder(this, "keep")
                        .setSmallIcon(R.drawable.icon)
                        .setContentTitle("silobox")
                        .setContentText("Containers can go on running")
                        .setContentIntent(open)
                        .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, notification);
        }
        Usb.serve(this);
        return START_NOT_STICKY;
    }

    /** The user has closed the window: without containers there is nothing to keep. */
    @Override
    public void onTaskRemoved(Intent intent) {
        // Android only shows an application its own processes.
        String[] processes = new File("/proc").list((folder, name) -> name.matches("[0-9]+"));
        if (processes == null || processes.length <= 1) {
            stopSelf();
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
