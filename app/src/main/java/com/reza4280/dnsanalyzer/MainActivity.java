
package com.reza4280.dnsanalyzer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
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
    private TextView statusText;
    private Button scanButton;
    private Button stopButton;

    private volatile boolean scanning = false;
    private volatile boolean stopRequested = false;

    private String expandedDns = null;

    private final int timeout = 2000;

    private static final int GREEN = 0xFF4CAF50;
    private static final int RED = 0xFFF44336;
    private static final int YELLOW = 0xFFFFD54F;
    private static final int WHITE = 0xFFFFFFFF;
    private static final int GRAY = 0xFFAAAAAA;

    private static final String[] TELEGRAM_DOMAINS = {
            "api.telegram.org",
            "t.me",
            "telegram.org"
    };

    private static class DnsResult {

        long udp = -1;
        long tcp = -1;

        int api = -1;
        int tme = -1;
        int telegram = -1;

        boolean udpOk() {
            return udp >= 0;
        }

        boolean tcpOk() {
            return tcp >= 0;
        }

        boolean isBothActive() {
            return udpOk() && tcpOk();
        }

        boolean isActive() {
            return udpOk() || tcpOk();
        }

        long averagePing() {
            if (isBothActive()) {
                return (udp + tcp) / 2;
            }
            return Long.MAX_VALUE;
        }

        long singlePing() {
            if (udpOk() && !tcpOk()) return udp;
            if (tcpOk() && !udpOk()) return tcp;
            return Long.MAX_VALUE;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        preferences = getSharedPreferences(
                "dns_storage",
                MODE_PRIVATE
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
                    .append(";").append(r.udp)
                    .append(";").append(r.tcp)
                    .append(";").append(r.api)
                    .append(";").append(r.tme)
                    .append(";").append(r.telegram)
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

            if (parts.length < 3) continue;

            try {

                DnsResult r = new DnsResult();

                r.udp = Long.parseLong(parts[1]);
                r.tcp = Long.parseLong(parts[2]);

                if (parts.length >= 6) {
                    r.api = Integer.parseInt(parts[3]);
                    r.tme = Integer.parseInt(parts[4]);
                    r.telegram = Integer.parseInt(parts[5]);
                }

                results.put(parts[0], r);

            } catch (Exception ignored) {
            }
        }
    }

    private void buildInterface() {

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(20, 20, 20, 20);
        root.setBackgroundColor(0xFF101010);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextSize(25);
        title.setTextColor(YELLOW);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 15, 0, 20);
        root.addView(title);

        TextView description = new TextView(this);
        description.setText(
                "آزمایش DNS و بررسی سازگاری با دامنه‌های تلگرام"
        );
        description.setTextColor(WHITE);
        description.setTextSize(14);
        description.setGravity(Gravity.CENTER);
        description.setPadding(0, 0, 0, 12);
        root.addView(description);

        Button addButton = new Button(this);
        addButton.setText("افزودن DNS");
        root.addView(addButton);

        scanButton = new Button(this);
        scanButton.setText("شروع اسکن");
        root.addView(scanButton);

        stopButton = new Button(this);
        stopButton.setText("توقف اسکن");
        stopButton.setEnabled(false);
        root.addView(stopButton);

        statusText = new TextView(this);
        statusText.setText("آماده اسکن");
        statusText.setTextColor(YELLOW);
        statusText.setTextSize(14);
        statusText.setPadding(0, 15, 0, 15);
        root.addView(statusText);

        ScrollView scrollView = new ScrollView(this);

        dnsContainer = new LinearLayout(this);
        dnsContainer.setOrientation(LinearLayout.VERTICAL);

        scrollView.addView(dnsContainer);

        root.addView(
                scrollView,
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        0,
                        1
                )
        );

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

            DnsResult r = results.get(dns);

            boolean expanded = dns.equals(expandedDns);

            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(12, 12, 12, 12);

            GradientDrawable background = new GradientDrawable();
            background.setColor(0xFF202020);
            background.setCornerRadius(18);
            card.setBackground(background);

            LinearLayout.LayoutParams cardParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                    );

            cardParams.setMargins(0, 7, 0, 7);

            dnsContainer.addView(card, cardParams);

            LinearLayout header = new LinearLayout(this);
            header.setOrientation(LinearLayout.HORIZONTAL);
            header.setGravity(Gravity.CENTER_VERTICAL);

            TextView address = new TextView(this);
            address.setText(dns);
            address.setTextSize(17);
            address.setTextColor(
                    r == null ? WHITE : (r.isActive() ? GREEN : RED)
            );

            header.addView(
                    address,
                    new LinearLayout.LayoutParams(
                            0,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            1
                    )
            );

            Button copyButton = new Button(this);
            copyButton.setText("کپی");
            copyButton.setTextSize(10);
            copyButton.setOnClickListener(v -> copyDns(dns));
            header.addView(copyButton);

            Button deleteButton = new Button(this);
            deleteButton.setText("حذف");
            deleteButton.setTextSize(10);
            deleteButton.setOnClickListener(v -> confirmDelete(dns));
            header.addView(deleteButton);

            card.addView(header);

            TextView hint = new TextView(this);
            hint.setText(expanded
                    ? "برای بستن جزئیات لمس کن ▲"
                    : "برای نمایش جزئیات لمس کن ▼");
            hint.setTextColor(GRAY);
            hint.setTextSize(11);
            hint.setPadding(0, 8, 0, 2);
            card.addView(hint);

            View.OnClickListener toggle = v -> {
                if (dns.equals(expandedDns)) {
                    expandedDns = null;
                } else {
                    expandedDns = dns;
                }
                updateInterface();
            };

            address.setOnClickListener(toggle);
            hint.setOnClickListener(toggle);
            card.setOnClickListener(toggle);

            if (expanded) {

                addDivider(card);

                if (r == null) {

                    addInfoLine(
                            card,
                            "هنوز آزمایش نشده است",
                            GRAY
                    );

                } else {

                    addInfoLine(
                            card,
                            "وضعیت DNS: " +
                                    (r.isActive()
                                            ? "پاسخ‌گو"
                                            : "بدون پاسخ"),
                            r.isActive() ? GREEN : RED
                    );

                    addProtocolLine(card, "UDP", r.udp);
                    addProtocolLine(card, "TCP", r.tcp);

                    addDivider(card);

                    TextView telegramTitle = new TextView(this);
                    telegramTitle.setText("بررسی دامنه‌های تلگرام");
                    telegramTitle.setTextColor(YELLOW);
                    telegramTitle.setTextSize(14);
                    telegramTitle.setPadding(0, 8, 0, 8);
                    card.addView(telegramTitle);

                    addDomainLine(card, "api.telegram.org", r.api);
                    addDomainLine(card, "t.me", r.tme);
                    addDomainLine(card, "telegram.org", r.telegram);

                    addDivider(card);

                    addInfoLine(
                            card,
                            getDomainSummary(r),
                            getDomainSummaryColor(r)
                    );

                    if (r.isBothActive()) {
                        addInfoLine(
                                card,
                                "میانگین پینگ UDP و TCP: "
                                        + r.averagePing() + " ms",
                                GREEN
                        );
                    }
                }
            }
        }
    }

    private void addDivider(LinearLayout parent) {

        View line = new View(this);
        line.setBackgroundColor(0xFF444444);

        LinearLayout.LayoutParams params =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        1
                );

        params.setMargins(0, 8, 0, 8);
        parent.addView(line, params);
    }

    private void addInfoLine(
            LinearLayout parent,
            String message,
            int color) {

        TextView text = new TextView(this);
        text.setText(message);
        text.setTextColor(color);
        text.setTextSize(13);
        text.setPadding(0, 4, 0, 4);

        parent.addView(text);
    }

    private void addProtocolLine(
            LinearLayout parent,
            String protocol,
            long ping) {

        if (ping >= 0) {
            addInfoLine(
                    parent,
                    protocol + ": پاسخ دریافت شد | زمان: "
                            + ping + " ms",
                    GREEN
            );
        } else {
            addInfoLine(
                    parent,
                    protocol + ": بدون پاسخ یا خطا",
                    RED
            );
        }
    }

    private void addDomainLine(
            LinearLayout parent,
            String domain,
            int result) {

        String message;
        int color;

        if (result == 1) {
            message = domain + " : پاسخ دریافت شد";
            color = GREEN;
        } else if (result == 0) {
            message = domain + " : پاسخ مناسب دریافت نشد";
            color = RED;
        } else {
            message = domain + " : آزمایش نشده";
            color = GRAY;
        }

        addInfoLine(parent, message, color);
    }

    private String getDomainSummary(DnsResult r) {

        int tested = 0;
        int successful = 0;

        int[] values = {r.api, r.tme, r.telegram};

        for (int value : values) {
            if (value != -1) tested++;
            if (value == 1) successful++;
        }

        if (tested == 0) {
            return "نتیجه تست دامنه‌ها هنوز مشخص نیست";
        }

        return "دامنه‌های پاسخ‌گو: " + successful + " از " + tested;
    }

    private int getDomainSummaryColor(DnsResult r) {

        int successful = 0;

        if (r.api == 1) successful++;
        if (r.tme == 1) successful++;
        if (r.telegram == 1) successful++;

        if (successful == 3) return GREEN;
        if (successful > 0) return YELLOW;

        if (r.api == -1 && r.tme == -1 && r.telegram == -1) {
            return GRAY;
        }

        return RED;
    }

    // رتبه‌بندی:
    // 0 = UDP و TCP هر دو موفق
    // 1 = فقط یکی موفق
    // 2 = هیچ‌کدام موفق نیست
    // 3 = هنوز آزمایش نشده

    private int getRank(DnsResult r) {

        if (r == null) return 3;

        if (r.isBothActive()) return 0;

        if (r.isActive()) return 1;

        return 2;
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
                        ra.averagePing(),
                        rb.averagePing()
                );
            }

            if (rankA == 1) {
                return Long.compare(
                        ra.singlePing(),
                        rb.singlePing()
                );
            }

            return 0;
        });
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
                    "DNS کپی شد",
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
                    results.remove(dns);

                    if (dns.equals(expandedDns)) {
                        expandedDns = null;
                    }

                    saveDnsList();
                    saveResults();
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

        input.setInputType(
                InputType.TYPE_CLASS_TEXT |
                        InputType.TYPE_TEXT_FLAG_MULTI_LINE
        );

        input.setHint(
                "هر DNS را در یک خط وارد کن\n"
                        + "8.8.8.8\n"
                        + "udp://1.1.1.1"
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
                            "اضافه شد: " + added
                                    + " | تکراری: " + duplicate
                                    + " | نامعتبر: " + invalid,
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
                "(?i)^(udp|tcp|doh|dot)://",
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
                if (value < 0 || value > 255) return false;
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
        expandedDns = null;
        updateInterface();

        statusText.setText("اسکن شروع شد...");

        ArrayList<String> targets = new ArrayList<>(dnsList);

        executor.execute(() -> {

            int completed = 0;

            for (String dns : targets) {

                if (stopRequested) break;

                DnsResult r = new DnsResult();

                r.udp = testUdp(dns);

                if (!stopRequested) {
                    r.tcp = testTcp(dns);
                }

                if (!stopRequested) {
                    r.api = testDomain(dns, TELEGRAM_DOMAINS[0]);
                }

                if (!stopRequested) {
                    r.tme = testDomain(dns, TELEGRAM_DOMAINS[1]);
                }

                if (!stopRequested) {
                    r.telegram = testDomain(
                            dns,
                            TELEGRAM_DOMAINS[2]
                    );
                }

                DnsResult finalResult = r;

                runOnUiThread(() -> {

                    results.put(dns, finalResult);

                    saveResults();
                    updateInterface();
                });

                completed++;

                int current = completed;

                runOnUiThread(() -> {
                    statusText.setText(
                            "در حال اسکن: " + current
                                    + " از " + targets.size()
                                    + " DNS"
                    );
                });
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
        return testUdpQuery(dns, "example.com");
    }

    private long testUdpQuery(String dns, String domain) {

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery(domain);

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

            long elapsed = System.currentTimeMillis() - start;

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

            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery("example.com");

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
                return -1;
            }

            byte[] response = new byte[length];
            input.readFully(response);

            long elapsed = System.currentTimeMillis() - start;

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

    private int testDomain(String dns, String domain) {

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery(domain);

            socket.setSoTimeout(timeout);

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

            int length = response.getLength();
            byte[] data = response.getData();

            if (!isValidDnsResponse(data, length, query)) {
                return 0;
            }

            int flags = data[3] & 0x0F;

            if (flags != 0) {
                return 0;
            }

            int answerCount =
                    ((data[6] & 0xFF) << 8)
                            | (data[7] & 0xFF);

            return answerCount > 0 ? 1 : 0;

        } catch (Exception e) {
            return 0;
        }
    }

    private byte[] createDnsQuery(String domain) {

        try {

            ByteArrayOutputStream bytes =
                    new ByteArrayOutputStream();

            DataOutputStream output =
                    new DataOutputStream(bytes);

            int id = (int) (System.nanoTime() & 0xFFFF);

            output.writeShort(id);
            output.writeShort(0x0100);
            output.writeShort(1);
            output.writeShort(0);
            output.writeShort(0);
            output.writeShort(0);

            String[] labels = domain.split("\\.");

            for (String label : labels) {

                byte[] labelBytes =
                        label.getBytes(StandardCharsets.US_ASCII);

                output.writeByte(labelBytes.length);
                output.write(labelBytes);
            }

            output.writeByte(0);
            output.writeShort(1);
            output.writeShort(1);

            output.flush();

            return bytes.toByteArray();

        } catch (Exception e) {
            return new byte[0];
        }
    }

    private boolean isValidDnsResponse(
            byte[] response,
            int length,
            byte[] query) {

        if (response == null
                || query == null
                || length < 12
                || query.length < 2) {
            return false;
        }

        int responseId =
                ((response[0] & 0xFF) << 8)
                        | (response[1] & 0xFF);

        int queryId =
                ((query[0] & 0xFF) << 8)
                        | (query[1] & 0xFF);

        boolean isResponse = (response[2] & 0x80) != 0;

        return responseId == queryId && isResponse;
    }

    @Override
    protected void onDestroy() {

        stopRequested = true;
        executor.shutdownNow();

        super.onDestroy();
    }
}
