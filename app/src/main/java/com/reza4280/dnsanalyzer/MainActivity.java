
package com.reza4280.dnsanalyzer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private final ArrayList<String> dnsList = new ArrayList<>();
    private final HashMap<String, DnsResult> results = new HashMap<>();

    private final ExecutorService executor =
            Executors.newSingleThreadExecutor();

    private SharedPreferences preferences;

    private LinearLayout dnsContainer;
    private TextView resultText;
    private TextView statusText;
    private Button scanButton;
    private Button stopButton;

    private volatile boolean scanning = false;
    private volatile boolean stopRequested = false;

    private final int timeout = 2000;

    private static final int GREEN = 0xFF4CAF50;
    private static final int RED = 0xFFF44336;
    private static final int YELLOW = 0xFFFFD54F;
    private static final int WHITE = 0xFFFFFFFF;

    private static class DnsResult {
        long udp = -1;
        long tcp = -1;

        boolean isActive() {
            return udp >= 0 || tcp >= 0;
        }

        long bestPing() {
            if (udp >= 0 && tcp >= 0) {
                return Math.min(udp, tcp);
            }
            if (udp >= 0) return udp;
            if (tcp >= 0) return tcp;
            return Long.MAX_VALUE;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        preferences = getSharedPreferences(
                "dns_storage", MODE_PRIVATE
        );

        loadData();
        buildInterface();
    }

    private void loadData() {

        if (preferences.contains("dns_list")) {

            String saved = preferences.getString("dns_list", "");

            if (saved != null && !saved.isEmpty()) {
                String[] items = saved.split("\n");

                for (String item : items) {
                    if (isValidIp(item) && !dnsList.contains(item)) {
                        dnsList.add(item);
                    }
                }
            }

        } else {

            String[] defaults = {
                    "1.1.1.1",
                    "8.8.8.8",
                    "9.9.9.9",
                    "223.5.5.5",
                    "217.218.26.78",
                    "199.85.127.10",
                    "8.26.56.26",
                    "217.218.26.77",
                    "156.154.70.1",
                    "208.67.222.222",
                    "46.38.143.236",
                    "208.67.220.220",
                    "217.144.107.239",
                    "194.225.62.66"
            };

            Collections.addAll(dnsList, defaults);
            saveDnsList();
        }

        loadResults();
    }

    private void saveDnsList() {
        StringBuilder saved = new StringBuilder();

        for (String dns : dnsList) {
            saved.append(dns).append("\n");
        }

        preferences.edit()
                .putString("dns_list", saved.toString())
                .apply();
    }

    private void saveResults() {

        StringBuilder saved = new StringBuilder();

        for (Map.Entry<String, DnsResult> entry : results.entrySet()) {

            DnsResult r = entry.getValue();

            saved.append(entry.getKey())
                    .append(";")
                    .append(r.udp)
                    .append(";")
                    .append(r.tcp)
                    .append("\n");
        }

        preferences.edit()
                .putString("last_results", saved.toString())
                .apply();
    }

    private void loadResults() {

        String saved = preferences.getString("last_results", "");

        if (saved == null || saved.isEmpty()) return;

        String[] lines = saved.split("\n");

        for (String line : lines) {

            String[] parts = line.split(";");

            if (parts.length != 3) continue;

            try {
                DnsResult r = new DnsResult();

                r.udp = Long.parseLong(parts[1]);
                r.tcp = Long.parseLong(parts[2]);

                results.put(parts[0], r);

            } catch (Exception ignored) {
            }
        }
    }

    private void buildInterface() {

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 24, 24, 24);
        root.setBackgroundColor(0xFF101010);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextSize(25);
        title.setTextColor(YELLOW);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 15, 0, 25);
        root.addView(title);

        TextView description = new TextView(this);
        description.setText("آزمایش و بررسی پاسخ‌دهی سرورهای DNS");
        description.setTextColor(WHITE);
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
        statusText.setTextColor(YELLOW);
        statusText.setTextSize(15);
        statusText.setPadding(0, 20, 0, 15);
        root.addView(statusText);

        ScrollView scrollView = new ScrollView(this);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        TextView listTitle = new TextView(this);
        listTitle.setText("فهرست DNSها");
        listTitle.setTextColor(YELLOW);
        listTitle.setTextSize(18);
        listTitle.setPadding(0, 15, 0, 10);
        content.addView(listTitle);

        dnsContainer = new LinearLayout(this);
        dnsContainer.setOrientation(LinearLayout.VERTICAL);
        content.addView(dnsContainer);

        TextView resultTitle = new TextView(this);
        resultTitle.setText("\nنتایج اسکن");
        resultTitle.setTextColor(YELLOW);
        resultTitle.setTextSize(18);
        resultTitle.setPadding(0, 15, 0, 10);
        content.addView(resultTitle);

        resultText = new TextView(this);
        resultText.setTextColor(WHITE);
        resultText.setTextSize(14);
        resultText.setPadding(12, 12, 12, 12);
        content.addView(resultText);

        scrollView.addView(content);

        root.addView(scrollView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1
        ));

        setContentView(root);

        addButton.setOnClickListener(v -> showAddDialog());

        scanButton.setOnClickListener(v -> startScan());

        stopButton.setOnClickListener(v -> {
            stopRequested = true;
            statusText.setText("درخواست توقف ارسال شد...");
        });

        updateInterface();
    }

    private void updateInterface() {

        sortDnsList();

        dnsContainer.removeAllViews();

        for (String dns : dnsList) {

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(4, 8, 4, 8);

            TextView address = new TextView(this);
            address.setText(dns);
            address.setTextColor(WHITE);
            address.setTextSize(15);

            DnsResult r = results.get(dns);

            if (r != null && r.isActive()) {
                address.setTextColor(GREEN);
            } else if (r != null) {
                address.setTextColor(RED);
            }

            row.addView(address, new LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    1
            ));

            Button copyButton = new Button(this);
            copyButton.setText("کپی");
            copyButton.setTextSize(11);

            copyButton.setOnClickListener(v -> copyDns(dns));

            row.addView(copyButton);

            Button deleteButton = new Button(this);
            deleteButton.setText("حذف");
            deleteButton.setTextSize(11);

            deleteButton.setOnClickListener(v -> confirmDelete(dns));

            row.addView(deleteButton);

            dnsContainer.addView(row);

        }

        updateResultsText();
    }

    private void sortDnsList() {

        Collections.sort(dnsList, (a, b) -> {

            DnsResult ra = results.get(a);
            DnsResult rb = results.get(b);

            int rankA = getRank(ra);
            int rankB = getRank(rb);

            if (rankA != rankB) {
                return Integer.compare(rankA, rankB);
            }

            if (rankA == 0) {
                return Long.compare(
                        ra.bestPing(),
                        rb.bestPing()
                );
            }

            return 0;
        });
    }

    private int getRank(DnsResult r) {

        if (r == null) return 1;

        if (r.isActive()) return 0;

        return 2;
    }

    private void updateResultsText() {

        SpannableStringBuilder text =
                new SpannableStringBuilder();

        if (results.isEmpty()) {
            text.append("هنوز اسکن انجام نشده است.");
            resultText.setText(text);
            return;
        }

        for (String dns : dnsList) {

            DnsResult r = results.get(dns);

            if (r == null) continue;

            text.append("DNS: " + dns + "\n");

            appendStatus(text, "UDP", r.udp);
            appendStatus(text, "TCP", r.tcp);

            text.append("\n");
        }

        resultText.setText(text);
    }

    private void appendStatus(
            SpannableStringBuilder text,
            String protocol,
            long ping) {

        int start = text.length();

        if (ping >= 0) {
            text.append(protocol + ": پاسخ دریافت شد | زمان: "
                    + ping + " ms\n");

            text.setSpan(
                    new ForegroundColorSpan(GREEN),
                    start,
                    text.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            );

        } else {

            text.append(protocol + ": بدون پاسخ یا خطا\n");

            text.setSpan(
                    new ForegroundColorSpan(RED),
                    start,
                    text.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            );
        }
    }

    private void copyDns(String dns) {

        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(
                        Context.CLIPBOARD_SERVICE
                );

        if (clipboard != null) {

            clipboard.setPrimaryClip(
                    ClipData.newPlainText("DNS", dns)
            );

            Toast.makeText(
                    this,
                    "DNS کپی شد: " + dns,
                    Toast.LENGTH_SHORT
            ).show();
        }
    }

    private void confirmDelete(String dns) {

        new AlertDialog.Builder(this)
                .setTitle("حذف DNS")
                .setMessage(
                        "آیا می‌خواهی " + dns +
                        " را از فهرست حذف کنی؟"
                )
                .setPositiveButton("حذف", (dialog, which) -> {

                    dnsList.remove(dns);

                    saveDnsList();
                    updateInterface();

                    Toast.makeText(
                            this,
                            "DNS حذف شد",
                            Toast.LENGTH_SHORT
                    ).show();

                })
                .setNegativeButton("لغو", null)
                .show();
    }

    private void showAddDialog() {

        EditText input = new EditText(this);

        input.setHint(
                "هر DNS را در یک خط وارد کن\nمثلاً:\n8.8.8.8\nudp://1.1.1.1"
        );

        input.setSingleLine(false);
        input.setMinLines(4);
        input.setGravity(Gravity.TOP);

        new AlertDialog.Builder(this)
                .setTitle("افزودن چند DNS")
                .setView(input)
                .setPositiveButton("افزودن", (dialog, which) -> {

                    String raw = input.getText().toString();

                    String[] items = raw.split("[\\s,;]+");

                    int added = 0;
                    int duplicate = 0;
                    int invalid = 0;

                    for (String item : items) {

                        String dns = normalizeDns(item);

                        if (dns.isEmpty()) continue;

                        if (!isValidIp(dns)) {
                            invalid++;
                            continue;
                        }

                        if (dnsList.contains(dns)) {
                            duplicate++;
                            continue;
                        }

                        dnsList.add(dns);
                        added++;
                    }

                    saveDnsList();
                    updateInterface();

                    Toast.makeText(
                            this,
                            "اضافه شد: " + added +
                            " | تکراری: " + duplicate +
                            " | نامعتبر: " + invalid,
                            Toast.LENGTH_LONG
                    ).show();

                })
                .setNegativeButton("لغو", null)
                .show();
    }

    private String normalizeDns(String dns) {

        if (dns == null) return "";

        dns = dns.trim();

        dns = dns.replaceFirst(
                "(?i)^(udp|tcp)://",
                ""
        );

        return dns.trim();
    }

    private boolean isValidIp(String ip) {

        if (ip == null || !ip.matches(
                "^(\\d{1,3}\\.){3}\\d{1,3}$")) {
            return false;
        }

        String[] parts = ip.split("\\.");

        for (String part : parts) {

            try {

                int value = Integer.parseInt(part);

                if (value < 0 || value > 255) {
                    return false;
                }

            } catch (NumberFormatException e) {
                return false;
            }
        }

        return true;
    }

    private void startScan() {

        if (scanning) return;

        if (dnsList.isEmpty()) {

            Toast.makeText(
                    this,
                    "ابتدا DNS اضافه کن",
                    Toast.LENGTH_SHORT
            ).show();

            return;
        }

        scanning = true;
        stopRequested = false;

        scanButton.setEnabled(false);
        stopButton.setEnabled(true);

        results.clear();
        updateInterface();

        statusText.setText("اسکن شروع شد...");

        ArrayList<String> targets =
                new ArrayList<>(dnsList);

        executor.execute(() -> {

            int completed = 0;

            for (String dns : targets) {

                if (stopRequested) break;

                DnsResult r = new DnsResult();

                r.udp = testUdp(dns);

                if (!stopRequested) {
                    r.tcp = testTcp(dns);
                }

                DnsResult finalResult = r;

                runOnUiThread(() -> {

                    results.put(dns, finalResult);

                    saveResults();
                    updateInterface();

                });

                completed++;

                int current = completed;

                runOnUiThread(() ->
                        statusText.setText(
                                "در حال اسکن: " +
                                current + " از " +
                                targets.size()
                        )
                );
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

                saveResults();
                updateInterface();

            });
        });
    }

    private long testUdp(String dns) {

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress address =
                    InetAddress.getByName(dns);

            byte[] query = createDnsQuery();

            socket.setSoTimeout(timeout);

            long start = System.currentTimeMillis();

            DatagramPacket request = new DatagramPacket(
                    query,
                    query.length,
                    address,
                    53
            );

            socket.send(request);

            byte[] buffer = new byte[1500];

            DatagramPacket response = new DatagramPacket(
                    buffer,
                    buffer.length
            );

            socket.receive(response);

            long elapsed =
                    System.currentTimeMillis() - start;

            boolean valid = isValidDnsResponse(
                    response.getData(),
                    response.getLength(),
                    query
            );

            return valid ? elapsed : -1;

        } catch (Exception e) {
            return -1;
        }
    }

    private long testTcp(String dns) {

        try (Socket socket = new Socket()) {

            InetAddress address =
                    InetAddress.getByName(dns);

            byte[] query = createDnsQuery();

            long start = System.currentTimeMillis();

            socket.connect(
                    new InetSocketAddress(address, 53),
                    timeout
            );

            socket.setSoTimeout(timeout);

            DataOutputStream output =
                    new DataOutputStream(
                            socket.getOutputStream()
                    );

            DataInputStream input =
                    new DataInputStream(
                            socket.getInputStream()
                    );

            output.writeShort(query.length);
            output.write(query);
            output.flush();

            int length = input.readUnsignedShort();

            if (length < 12 || length > 4096) {
                return -1;
            }

            byte[] response = new byte[length];

            input.readFully(response);

            long elapsed =
                    System.currentTimeMillis() - start;

            boolean valid = isValidDnsResponse(
                    response,
                    response.length,
                    query
            );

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
            byte[] response,
            int length,
            byte[] query) {

        if (response == null || length < 12) {
            return false;
        }

        int responseId =
                ((response[0] & 0xFF) << 8) |
                (response[1] & 0xFF);

        int queryId =
                ((query[0] & 0xFF) << 8) |
                (query[1] & 0xFF);

        boolean isResponse =
                (response[2] & 0x80) != 0;

        return responseId == queryId && isResponse;
    }

    @Override
    protected void onDestroy() {

        stopRequested = true;
        executor.shutdownNow();

        super.onDestroy();
    }
}
