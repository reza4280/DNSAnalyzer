
package com.reza4280.dnsanalyzer;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private final ArrayList<String> dnsList = new ArrayList<>();
    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private TextView resultText;
    private TextView statusText;
    private Button scanButton;
    private Button stopButton;

    private volatile boolean scanning = false;
    private volatile boolean stopRequested = false;

    private final int timeout = 2000;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        dnsList.add("1.1.1.1");
        dnsList.add("8.8.8.8");
        dnsList.add("9.9.9.9");
        dnsList.add("223.5.5.5");

        buildInterface();
    }

    private void buildInterface() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 24, 24, 24);
        root.setBackgroundColor(0xFF101010);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextSize(25);
        title.setTextColor(0xFFFFD54F);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 15, 0, 25);
        root.addView(title);

        TextView description = new TextView(this);
        description.setText("آزمایش و بررسی پاسخ‌دهی سرورهای DNS");
        description.setTextColor(0xFFFFFFFF);
        description.setTextSize(15);
        description.setGravity(Gravity.CENTER);
        root.addView(description);

        Button addButton = new Button(this);
        addButton.setText("افزودن DNS");
        root.addView(addButton);

        scanButton = new Button(this);
        scanButton.setText("شروع اسکن DNS");
        root.addView(scanButton);

        stopButton = new Button(this);
        stopButton.setText("توقف اسکن");
        stopButton.setEnabled(false);
        root.addView(stopButton);

        statusText = new TextView(this);
        statusText.setText("آماده اسکن");
        statusText.setTextColor(0xFFFFD54F);
        statusText.setTextSize(15);
        statusText.setPadding(0, 20, 0, 15);
        root.addView(statusText);

        ScrollView scrollView = new ScrollView(this);

        resultText = new TextView(this);
        resultText.setTextColor(0xFFFFFFFF);
        resultText.setTextSize(14);
        resultText.setTextIsSelectable(true);
        resultText.setPadding(12, 12, 12, 12);

        scrollView.addView(resultText);
        root.addView(scrollView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1
        ));

        setContentView(root);

        updateDnsList();

        addButton.setOnClickListener(v -> showAddDialog());

        scanButton.setOnClickListener(v -> startScan());

        stopButton.setOnClickListener(v -> {
            stopRequested = true;
            statusText.setText("درخواست توقف ارسال شد...");
        });
    }

    private void updateDnsList() {
        StringBuilder text = new StringBuilder("فهرست DNSها:\n\n");

        for (String dns : dnsList) {
            text.append("• ").append(dns).append("\n");
        }

        text.append("\nنتایج اسکن پس از شروع نمایش داده می‌شوند.");
        resultText.setText(text.toString());
    }

    private void showAddDialog() {
        EditText input = new EditText(this);
        input.setHint("مثلاً 8.8.4.4");
        input.setSingleLine(true);

        new AlertDialog.Builder(this)
                .setTitle("افزودن سرور DNS")
                .setView(input)
                .setPositiveButton("افزودن", (dialog, which) -> {
                    String dns = input.getText().toString().trim();

                    if (!isValidIp(dns)) {
                        Toast.makeText(this,
                                "آدرس IP معتبر وارد کن",
                                Toast.LENGTH_SHORT).show();
                        return;
                    }

                    if (dnsList.contains(dns)) {
                        Toast.makeText(this,
                                "این DNS قبلاً اضافه شده",
                                Toast.LENGTH_SHORT).show();
                        return;
                    }

                    dnsList.add(dns);
                    updateDnsList();
                })
                .setNegativeButton("لغو", null)
                .show();
    }

    private boolean isValidIp(String ip) {
        if (ip == null || !ip.matches(
                "^(\\d{1,3}\\.){3}\\d{1,3}$")) {
            return false;
        }

        String[] parts = ip.split("\\.");

        for (String part : parts) {
            int value;

            try {
                value = Integer.parseInt(part);
            } catch (NumberFormatException e) {
                return false;
            }

            if (value < 0 || value > 255) {
                return false;
            }
        }

        return true;
    }

    private void startScan() {
        if (scanning) return;

        scanning = true;
        stopRequested = false;

        scanButton.setEnabled(false);
        stopButton.setEnabled(true);
        resultText.setText("اسکن شروع شد...\n\n");

        ArrayList<String> targets = new ArrayList<>(dnsList);

        executor.execute(() -> {
            StringBuilder report = new StringBuilder();

            for (String dns : targets) {
                if (stopRequested) break;

                String result = testDns(dns);

                report.append(result).append("\n\n");

                runOnUiThread(() -> resultText.setText(
                        "نتایج اسکن:\n\n" + report
                ));
            }

            runOnUiThread(() -> {
                scanning = false;
                scanButton.setEnabled(true);
                stopButton.setEnabled(false);

                if (stopRequested) {
                    statusText.setText("اسکن متوقف شد.");
                } else {
                    statusText.setText("اسکن به پایان رسید.");
                }

                resultText.setText("نتایج اسکن:\n\n" + report);
            });
        });
    }

    private String testDns(String dns) {
        StringBuilder result = new StringBuilder();

        result.append("DNS: ").append(dns).append("\n");

        long udpTime = testUdp(dns);

        if (udpTime >= 0) {
            result.append("UDP: پاسخ دریافت شد")
                    .append(" | زمان: ")
                    .append(udpTime).append(" ms\n");
        } else {
            result.append("UDP: بدون پاسخ یا خطا\n");
        }

        if (stopRequested) return result.toString();

        long tcpTime = testTcp(dns);

        if (tcpTime >= 0) {
            result.append("TCP: پاسخ دریافت شد")
                    .append(" | زمان: ")
                    .append(tcpTime).append(" ms\n");
        } else {
            result.append("TCP: بدون پاسخ یا خطا\n");
        }

        return result.toString();
    }

    private long testUdp(String dns) {
        try {
            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery();

            DatagramSocket socket = new DatagramSocket();
            socket.setSoTimeout(timeout);

            long start = System.currentTimeMillis();

            DatagramPacket request = new DatagramPacket(
                    query, query.length, address, 53
            );

            socket.send(request);

            byte[] buffer = new byte[1500];
            DatagramPacket response = new DatagramPacket(
                    buffer, buffer.length
            );

            socket.receive(response);

            long elapsed = System.currentTimeMillis() - start;

            boolean valid = isValidDnsResponse(
                    response.getData(),
                    response.getLength(),
                    query
            );

            socket.close();

            return valid ? elapsed : -1;

        } catch (Exception e) {
            return -1;
        }
    }

    private long testTcp(String dns) {
        try {
            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery();

            Socket socket = new Socket();

            long start = System.currentTimeMillis();

            socket.connect(
                    new InetSocketAddress(address, 53),
                    timeout
            );

            socket.setSoTimeout(timeout);

            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());

            DataInputStream input =
                    new DataInputStream(socket.getInputStream());

            output.writeShort(query.length);
            output.write(query);
            output.flush();

            int length = input.readUnsignedShort();

            if (length < 12 || length > 4096) {
                socket.close();
                return -1;
            }

            byte[] response = new byte[length];
            input.readFully(response);

            long elapsed = System.currentTimeMillis() - start;

            boolean valid = isValidDnsResponse(
                    response, response.length, query
            );

            socket.close();

            return valid ? elapsed : -1;

        } catch (Exception e) {
            return -1;
        }
    }

    private byte[] createDnsQuery() {
        byte[] query = new byte[29];

        int id = (int) (System.nanoTime() & 0xFFFF);

        query[0] = (byte) (id >> 8);
        query[1] = (byte) id;

        query[2] = 1;
        query[3] = 0;
        query[4] = 0;
        query[5] = 1;

        query[12] = 7;
        query[13] = 'e';
        query[14] = 'x';
        query[15] = 'a';
        query[16] = 'm';
        query[17] = 'p';
        query[18] = 'l';
        query[19] = 'e';

        query[20] = 3;
        query[21] = 'c';
        query[22] = 'o';
        query[23] = 'm';

        query[24] = 0;
        query[25] = 0;
        query[26] = 1;
        query[27] = 0;
        query[28] = 1;

        return query;
    }

    private boolean isValidDnsResponse(
            byte[] response, int length, byte[] query) {

        if (response == null || length < 12) {
            return false;
        }

        int responseId =
                ((response[0] & 0xFF) << 8) |
                (response[1] & 0xFF);

        int queryId =
                ((query[0] & 0xFF) << 8) |
                (query[1] & 0xFF);

        boolean isResponse = (response[2] & 0x80) != 0;
        int responseCode = response[3] & 0x0F;

        return responseId == queryId
                && isResponse
                && responseCode == 0;
    }

    @Override
    protected void onDestroy() {
        stopRequested = true;
        executor.shutdownNow();
        super.onDestroy();
    }
}
