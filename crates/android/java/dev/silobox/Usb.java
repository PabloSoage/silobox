package dev.silobox;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbConfiguration;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Process;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Tells the containers of the USB devices, and opens them: Android only does it for applications
 * that ask in Java, and asks the user. Whoever connects sends `list`, and gets them in JSON; or
 * `open` and the path of one, and gets a byte: `y`, with the file, or `n`.
 */
final class Usb {
    private static final String NAME = "dev.silobox.usb";
    private static final String ANSWER = "dev.silobox.USB";
    /** How long the user can take to answer. */
    private static final int PATIENCE = 60;

    private static boolean isServing;

    private final Context context;
    private final UsbManager manager;
    /** What each device says of itself, which is only known once the user lets it be opened. */
    private final Map<String, byte[]> known = new HashMap<>();

    private Usb(Context context) {
        this.context = context;
        manager = context.getSystemService(UsbManager.class);
    }

    /** From now on, and until the application ends. */
    static synchronized void serve(Context context) {
        if (isServing) {
            return;
        }
        Usb usb = new Usb(context.getApplicationContext());
        if (usb.manager == null) {
            return;
        }
        try {
            LocalServerSocket server = new LocalServerSocket(NAME);
            isServing = true;
            new Thread(() -> usb.listen(server), "usb").start();
        } catch (IOException error) {
            Log.w("silobox", "containers will not have USB devices", error);
        }
    }

    private void listen(LocalServerSocket server) {
        while (true) {
            try {
                LocalSocket one = server.accept();
                new Thread(() -> answer(one), "usb").start();
            } catch (IOException error) {
                Log.w("silobox", "somebody who asked for USB devices has gone", error);
            }
        }
    }

    private void answer(LocalSocket to) {
        try (to) {
            // The name can be seen by all.
            if (to.getPeerCredentials().getUid() != Process.myUid()) {
                return;
            }
            StringBuilder asked = new StringBuilder();
            for (int c; (c = to.getInputStream().read()) > 0 && c != '\n' && asked.length() < 100; ) {
                asked.append((char) c);
            }
            String text = asked.toString();
            if (text.equals("list")) {
                to.getOutputStream().write(list().toString().getBytes(StandardCharsets.UTF_8));
            } else if (text.startsWith("open ")) {
                open(text.substring(5), to);
            }
        } catch (IOException | JSONException | RuntimeException error) {
            Log.w("silobox", "a USB device", error);
        }
    }

    private void open(String name, LocalSocket to) throws IOException {
        UsbDevice device = manager.getDeviceList().get(name);
        UsbDeviceConnection connection =
                device != null && isAllowed(device) ? manager.openDevice(device) : null;
        if (connection == null) {
            to.getOutputStream().write('n');
            return;
        }
        try {
            remember(name, connection);
            // The number is of the connection, and what is sent is a copy.
            try (android.os.ParcelFileDescriptor file =
                    android.os.ParcelFileDescriptor.fromFd(connection.getFileDescriptor())) {
                to.setFileDescriptorsForSend(new FileDescriptor[] {file.getFileDescriptor()});
                to.getOutputStream().write('y');
            }
        } finally {
            connection.close();
        }
    }

    /** Asks the user, if it has not been asked before. Only one question at a time. */
    private synchronized boolean isAllowed(UsbDevice device) {
        if (manager.hasPermission(device)) {
            return true;
        }
        ArrayBlockingQueue<Boolean> answers = new ArrayBlockingQueue<>(1);
        BroadcastReceiver receiver =
                new BroadcastReceiver() {
                    @Override
                    public void onReceive(Context context, Intent intent) {
                        answers.offer(true);
                    }
                };
        // Only this application can send it.
        context.registerReceiver(receiver, new IntentFilter(ANSWER), Context.RECEIVER_NOT_EXPORTED);
        try {
            Intent answer = new Intent(ANSWER).setPackage(context.getPackageName());
            manager.requestPermission(
                    device, PendingIntent.getBroadcast(context, 0, answer, PendingIntent.FLAG_MUTABLE));
            answers.poll(PATIENCE, TimeUnit.SECONDS);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
        } finally {
            context.unregisterReceiver(receiver);
        }
        return manager.hasPermission(device);
    }

    private byte[] remember(String name, UsbDeviceConnection connection) {
        byte[] all = connection.getRawDescriptors();
        synchronized (known) {
            if (all != null) {
                known.put(name, all);
            }
        }
        return all;
    }

    private JSONArray list() throws JSONException {
        Map<String, UsbDevice> devices = manager.getDeviceList();
        synchronized (known) {
            known.keySet().retainAll(devices.keySet());
        }
        JSONArray all = new JSONArray();
        for (UsbDevice device : devices.values()) {
            byte[] descriptors = descriptors(device);
            String serial = null;
            try {
                serial = device.getSerialNumber();
            } catch (SecurityException error) {
                // Not before the user says so.
            }
            JSONArray texts = new JSONArray();
            for (String text : new String[] {device.getManufacturerName(), device.getProductName(), serial}) {
                texts.put(text == null ? JSONObject.NULL : text);
            }
            all.put(new JSONObject()
                    .put("name", device.getDeviceName())
                    .put("texts", texts)
                    .put("descriptors", Base64.getEncoder().encodeToString(descriptors)));
        }
        return all;
    }

    private byte[] descriptors(UsbDevice device) {
        byte[] all;
        synchronized (known) {
            all = known.get(device.getDeviceName());
        }
        if (all == null && manager.hasPermission(device)) {
            UsbDeviceConnection connection = manager.openDevice(device);
            if (connection != null) {
                all = remember(device.getDeviceName(), connection);
                connection.close();
            }
        }
        return all != null ? all : made(device);
    }

    /** What Android tells of a device that cannot be opened yet, as the device would say it. */
    private static byte[] made(UsbDevice device) {
        ByteBuffer head = ByteBuffer.allocate(18).order(ByteOrder.LITTLE_ENDIAN);
        head.put((byte) 18).put((byte) 1).putShort((short) 0x200);
        head.put((byte) device.getDeviceClass()).put((byte) device.getDeviceSubclass());
        head.put((byte) device.getDeviceProtocol()).put((byte) 64);
        head.putShort((short) device.getVendorId()).putShort((short) device.getProductId());
        head.putShort(version(device.getVersion()));
        head.put(new byte[3]).put((byte) device.getConfigurationCount());
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        all.write(head.array(), 0, 18);
        for (int i = 0; i < device.getConfigurationCount(); i++) {
            UsbConfiguration configuration = device.getConfiguration(i);
            ByteArrayOutputStream parts = new ByteArrayOutputStream();
            int count = 0;
            for (int j = 0; j < configuration.getInterfaceCount(); j++) {
                UsbInterface part = configuration.getInterface(j);
                count += part.getAlternateSetting() == 0 ? 1 : 0;
                put(parts, 9, 4, part.getId(), part.getAlternateSetting(), part.getEndpointCount(),
                        part.getInterfaceClass(), part.getInterfaceSubclass(), part.getInterfaceProtocol(), 0);
                for (int k = 0; k < part.getEndpointCount(); k++) {
                    UsbEndpoint end = part.getEndpoint(k);
                    int most = end.getMaxPacketSize();
                    put(parts, 7, 5, end.getAddress(), end.getAttributes(), most, most >> 8, end.getInterval());
                }
            }
            int size = 9 + parts.size();
            int how = 0x80 | (configuration.isSelfPowered() ? 0x40 : 0) | (configuration.isRemoteWakeup() ? 0x20 : 0);
            put(all, 9, 2, size, size >> 8, count, configuration.getId(), 0, how, configuration.getMaxPower() / 2);
            all.write(parts.toByteArray(), 0, parts.size());
        }
        return all.toByteArray();
    }

    private static void put(ByteArrayOutputStream to, int... bytes) {
        for (int one : bytes) {
            to.write(one);
        }
    }

    /** `1.10` as 0x110. */
    private static short version(String text) {
        try {
            String[] parts = text.split("\\.");
            return (short) (Integer.parseInt(parts[0], 16) << 8 | Integer.parseInt(parts[1], 16));
        } catch (RuntimeException error) {
            return 0;
        }
    }
}
