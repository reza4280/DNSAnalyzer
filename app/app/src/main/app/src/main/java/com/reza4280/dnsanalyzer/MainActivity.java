package com.reza4280.dnsanalyzer;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.graphics.Typeface;
import android.view.Gravity;
import android.widget.*;
import android.text.InputType;

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;

public class MainActivity extends Activity {

    private LinearLayout root;
    private LinearLayout results;
    private TextView status;
    private Button scanButton;

    private final ExecutorService executor =
            Executors.newSingleThreadExecutor();

    private final List<String> dnsList = new ArrayList<>(
            Arrays.asList(
                    "1.1.1.1",
                    "8.8.8.8",
                    "9.9.9.9",
                    "223.5.5.5"
            )
    );

    private int completed = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(Color.rgb(7, 7, 7));
        getWindow().setNavigationBarColor(Color.rgb(7, 7, 7));

        buildInterface();
    }

    private void buildInterface() {

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(20, 25, 20, 20);
        root.setBackgroundColor(Color.rgb(7, 7, 7));

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);

        setContentView(scroll);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextColor(Color.WHITE);
        title.setTextSize(27);
        title.setTypeface(null, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);

        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("تحلیل و آزمایش سرورهای DNS");
        subtitle.setTextColor(Color.LTGRAY);
        subtitle.setTextSize(14);
        subtitle.setGravity(Gravity.CENTER);
        subtitle.setPadding(0, 8, 0, 20);

        root.addView(subtitle);

        status = new TextView(this);
        status.setText("آماده انجام آزمایش");
        status.setTextColor(Color.rgb(255, 210, 0));
        status.setTextSize(16);
        status.setPadding(0, 15, 0, 15);

        root.addView(status);

        scanButton = new Button(this);
        scanButton.setText("شروع اسکن DNS");
        root.addView(scanButton);

        scanButton.setOnClickListener(v -> startScan());

        Button addButton = new Button(this);
        addButton.setText("افزودن DNS جدید");
        root.addView(addButton);

        addButton.setOnClickListener(v -> addDns());

        TextView heading = new TextView(this);
        heading.setText("نتایج آزمایش");
        heading.setTextColor(Color.WHITE);
        heading.setTextSize(19);
        heading.setTypeface(null, Typeface.BOLD);
        heading.setPadding(0, 25, 0, 15);

        root.addView(heading);

        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);

        root.addView(results);

        renderDnsList();
    }

    private void renderDnsList() {

        results.removeAllViews();

        for (String dns : dnsList) {

            TextView item = new TextView(this);

            item.setText("DNS: " + dns);
            item.setTextColor(Color.WHITE);
            item.setTextSize(16);
            item.setPadding(15, 18, 15, 18);

            item.setBackgroundColor(Color.rgb(30, 30, 30));

            LinearLayout.LayoutParams params =
                    new LinearLayout.LayoutParams(
                            -1, -2
                    );

            params.setMargins(0, 0, 0, 10);

            results.addView(item, params);
        }
    }

    private void addDns() {

        EditText input = new EditText(this);
        input.setHint("مثلاً 8.8.4.4");
        input.setInputType(InputType.TYPE_CLASS_TEXT);
        input.setTextColor(Color.WHITE);
        input.setHintTextColor(Color.GRAY);

        new android.app.AlertDialog.Builder(this)
                .setTitle("افزودن DNS")
                .setView(input)
                .setPositiveButton("افزودن", (dialog, which) -> {

                    String value = input.getText().toString().trim();

                    if (isValidIPv4(value) && !dnsList.contains(value)) {

                        dnsList.add(value);
                        renderDnsList();

                    } else {

                        Toast.makeText(
                                this,
                                "آدرس IPv4 معتبر نیست یا تکراری است",
                                Toast.LENGTH_SHORT
                        ).show();
                    }
                })
                .setNegativeButton("انصراف", null)
                .show();
    }

    private boolean isValidIPv4(String ip) {

        if (ip == null) return false;

        String[] parts = ip.split("\\.", -1);

        if (parts.length != 4) return false;

        try {

            for (String part : parts) {

                if (part.isEmpty()) return false;

                if (part.length() > 1 && part.startsWith("0"))
                    return false;

                int n = Integer.parseInt(part);

                if (n < 0 || n > 255) return false;
            }

            return true;

        } catch (Exception e) {
            return false;
        }
    }

    private void startScan() {

        scanButton.setEnabled(false);
        results.removeAllViews();

        completed = 0;

        status.setText("در حال آزمایش DNSها...");

        List<String> snapshot = new ArrayList<>(dnsList);

        executor.execute(() -> {

            for (String dns : snapshot) {

                if (Thread.currentThread().isInterrupted()) break;

                DnsResult result = testDns(dns);

                runOnUiThread(() -> {

                    showResult(result);

                    completed++;

                    status.setText(
                            "آزمایش شده: " + completed +
                            " از " + snapshot.size()
                    );

                    if (completed == snapshot.size()) {
                        scanButton.setEnabled(true);
                        status.setText("آزمایش تمام شد");
                    }
                });
            }

            runOnUiThread(() -> scanButton.setEnabled(true));
        });
    }

    private DnsResult testDns(String server) {

        DnsResult result = new DnsResult();
        result.ip = server;

        result.udp = testUdp(server);
        result.tcp = testTcp(server);

        return result;
    }

    private long testUdp(String server) {

        try (DatagramSocket socket = new DatagramSocket()) {

            socket.setSoTimeout(2500);

            byte[] query = createDnsQuery();

            InetAddress address = InetAddress.getByName(server);

            DatagramPacket request = new DatagramPacket(
                    query,
                    query.length,
                    address,
                    53
            );

            long start = System.nanoTime();

            socket.send(request);

            byte[] buffer = new byte[512];

            DatagramPacket response = new DatagramPacket(
                    buffer,
                    buffer.length
            );

            socket.receive(response);

            long elapsed =
                    (System.nanoTime() - start) / 1000000;

            if (!validDnsResponse(buffer, response.getLength()))
                return -1;

            return elapsed;

        } catch (Exception e) {
            return -1;
        }
    }

    private long testTcp(String server) {

        try (Socket socket = new Socket()) {

            socket.connect(
                    new InetSocketAddress(server, 53),
                    2500
            );

            socket.setSoTimeout(2500);

            byte[] query = createDnsQuery();

            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());

            DataInputStream input =
                    new DataInputStream(socket.getInputStream());

            long start = System.nanoTime();

            output.writeShort(query.length);
            output.write(query);
            output.flush();

            int length = input.readUnsignedShort();

            if (length < 12 || length > 4096)
                return -1;

            byte[] response = new byte[length];

            input.readFully(response);

            long elapsed =
                    (System.nanoTime() - start) / 1000000;

            if (!validDnsResponse(response, response.length))
                return -1;

            return elapsed;

        } catch (Exception e) {
            return -1;
        }
    }

    private byte[] createDnsQuery() {

        ByteArrayOutputStream data =
                new ByteArrayOutputStream();

        DataOutputStream out =
                new DataOutputStream(data);

        try {

            out.writeShort(0x1234);
            out.writeShort(0x0100);
            out.writeShort(1);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(0);

            String[] labels = {"example", "com"};

            for (String label : labels) {

                byte[] bytes = label.getBytes("UTF-8");

                out.writeByte(bytes.length);
                out.write(bytes);
            }

            out.writeByte(0);

            out.writeShort(1);
            out.writeShort(1);

        } catch (Exception ignored) {
        }

        return data.toByteArray();
    }

    private boolean validDnsResponse(byte[] data, int length) {

        if (length < 12) return false;

        int id = ((data[0] & 255) << 8) | (data[1] & 255);

        int flags = ((data[2] & 255) << 8) | (data[3] & 255);

        int answers = ((data[6] & 255) << 8) | (data[7] & 255);

        int rcode = flags & 15;

        return id == 0x1234
                && (flags & 0x8000) != 0
                && rcode == 0
                && answers > 0;
    }

    private void showResult(DnsResult result) {

        TextView item = new TextView(this);

        String udpText = result.udp >= 0
                ? result.udp + " ms"
                : "ناموفق";

        String tcpText = result.tcp >= 0
                ? result.tcp + " ms"
                : "ناموفق";

        item.setText(
                "DNS: " + result.ip +
                "\nUDP: " + udpText +
                "\nTCP: " + tcpText
        );

        item.setTextColor(Color.WHITE);
        item.setTextSize(15);
        item.setPadding(15, 18, 15, 18);
        item.setBackgroundColor(Color.rgb(30, 30, 30));

        LinearLayout.LayoutParams params =
                new LinearLayout.LayoutParams(-1, -2);

        params.setMargins(0, 0, 0, 12);

        results.addView(item, params);
    }

    private static class DnsResult {
        String ip;
        long udp;
        long tcp;
    }

    @Override
    protected void onDestroy() {

        executor.shutdownNow();

        super.onDestroy();
    }
}
