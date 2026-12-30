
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

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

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

    private static final int TIMEOUT = 3500;
    private static final int HTTPS_RETRIES = 2;
    private static final int MAX_IPS_PER_DOMAIN = 4;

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

        // DNS resolution
        int api = -1;
        int tme = -1;
        int telegram = -1;

        // HTTPS connectivity
        int apiHttps = -1;
        int tmeHttps = -1;
        int telegramHttps = -1;

        // Legacy field
        int telegramConnection = -1;

        boolean udpOk() {
            return udp >= 0;
        }

        boolean tcpOk() {
            return tcp >= 0;
        }

        boolean bothOk() {
            return udpOk() && tcpOk();
        }

        boolean anyOk() {
            return udpOk() || tcpOk();
        }

        long averagePing() {
            if (bothOk()) {
                return (udp + tcp) / 2;
            }

            return Long.MAX_VALUE;
        }

        long singlePing() {
            if (udpOk() && !tcpOk()) return udp;
            if (tcpOk() && !udpOk()) return tcp;

            return Long.MAX_VALUE;
        }

        boolean apiHttpsOk() {
            return apiHttps == 1;
        }

        boolean isGreen() {
            return udpOk() && apiHttpsOk();
        }

        int httpsSuccessCount() {
            int count = 0;

            if (apiHttps == 1) count++;
            if (tmeHttps == 1) count++;
            if (telegramHttps == 1) count++;

            return count;
        }

        boolean hasAnyHttpsSuccess() {
            return httpsSuccessCount() > 0;
        }

        boolean isComplete() {
            return apiHttps != -1
                    && tmeHttps != -1
                    && telegramHttps != -1;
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

                for (String item : saved.split("\n")) {

                    String dns = normalizeDns(item);

                    if (isValidIp(dns) && !dnsList.contains(dns)) {
                        dnsList.add(dns);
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
                    .append(";").append(r.telegramConnection)
                    .append(";").append(r.apiHttps)
                    .append(";").append(r.tmeHttps)
                    .append(";").append(r.telegramHttps)
                    .append("\n");
        }

        preferences.edit()
                .putString("last_results", saved.toString())
                .apply();
    }

    private void loadResults() {

        String saved = preferences.getString("last_results", "");

        if (saved == null || saved.isEmpty()) return;

        for (String line : saved.split("\n")) {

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

                if (parts.length >= 7) {
                    r.telegramConnection =
                            Integer.parseInt(parts[6]);
                }

                if (parts.length >= 10) {
                    r.apiHttps = Integer.parseInt(parts[7]);
                    r.tmeHttps = Integer.parseInt(parts[8]);
                    r.telegramHttps = Integer.parseInt(parts[9]);
                } else if (parts.length >= 7
                        && r.telegramConnection == 1) {

                    // نتیجه قدیمی فقط برای نمایش تاریخی است.
                    // تست جدید باید دوباره اجرا شود.
                    r.apiHttps = -1;
                    r.tmeHttps = -1;
                    r.telegramHttps = -1;
                }

                results.put(parts[0], r);

            } catch (Exception ignored) {
            }
        }
    }

    private void buildInterface() {

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(16, 14, 16, 14);
        root.setBackgroundColor(0xFF101010);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextSize(25);
        title.setTextColor(YELLOW);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 12, 0, 16);
        root.addView(title);

        TextView description = new TextView(this);
        description.setText(
                "بررسی DNS و آزمایش اتصال امن به سرویس‌های تلگرام"
        );
        description.setTextColor(WHITE);
        description.setTextSize(13);
        description.setGravity(Gravity.CENTER);
        description.setPadding(0, 0, 0, 12);
        root.addView(description);

        Button addButton = new Button(this);
        addButton.setText("افزودن DNS");
        root.addView(addButton);

        scanButton = new Button(this);
        scanButton.setText("اسکن همه DNSها");
        root.addView(scanButton);

        stopButton = new Button(this);
        stopButton.setText("توقف اسکن");
        stopButton.setEnabled(false);
        root.addView(stopButton);

        statusText = new TextView(this);
        statusText.setText("آماده اسکن");
        statusText.setTextColor(YELLOW);
        statusText.setTextSize(14);
        statusText.setPadding(0, 12, 0, 12);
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

        scanButton.setOnClickListener(v -> startScanAll());

        stopButton.setOnClickListener(v -> {
            stopRequested = true;
            statusText.setText("درخواست توقف ارسال شد...");
        });

        updateInterface();
    }

    private Button createSmallButton(String text) {

        Button button = new Button(this);

        button.setText(text);
        button.setTextSize(10);
        button.setMinHeight(0);
        button.setMinimumHeight(0);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setPadding(7, 0, 7, 0);

        return button;
    }

    private void updateInterface() {

        sortDnsList();

        dnsContainer.removeAllViews();

        for (String dns : dnsList) {

            DnsResult r = results.get(dns);

            boolean expanded = dns.equals(expandedDns);

            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(10, 10, 10, 10);

            GradientDrawable background = new GradientDrawable();
            background.setColor(0xFF202020);
            background.setCornerRadius(18);
            card.setBackground(background);

            LinearLayout.LayoutParams cardParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                    );

            cardParams.setMargins(0, 6, 0, 6);
            dnsContainer.addView(card, cardParams);

            LinearLayout header = new LinearLayout(this);
            header.setOrientation(LinearLayout.HORIZONTAL);
            header.setGravity(Gravity.CENTER_VERTICAL);

            TextView address = new TextView(this);
            address.setText(dns);
            address.setTextSize(16);
            address.setTextColor(getDnsColor(r));

            header.addView(
                    address,
                    new LinearLayout.LayoutParams(
                            0,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            1
                    )
            );

            Button copyButton = createSmallButton("کپی");
            copyButton.setOnClickListener(v -> copyDns(dns));
            header.addView(copyButton);

            Button deleteButton = createSmallButton("حذف");
            deleteButton.setOnClickListener(v -> confirmDelete(dns));
            header.addView(deleteButton);

            card.addView(header);

            Button singleScanButton =
                    createSmallButton("اسکن همین DNS");

            singleScanButton.setEnabled(!scanning);

            singleScanButton.setOnClickListener(
                    v -> startSingleScan(dns)
            );

            card.addView(singleScanButton);

            TextView hint = new TextView(this);
            hint.setText(
                    expanded
                            ? "بستن جزئیات ▲"
                            : "نمایش جزئیات ▼"
            );

            hint.setTextColor(GRAY);
            hint.setTextSize(11);
            hint.setPadding(0, 7, 0, 2);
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
                            "وضعیت DNS",
                            YELLOW
                    );

                    addProtocolLine(card, "UDP", r.udp);
                    addProtocolLine(card, "TCP", r.tcp);

                    addDivider(card);

                    addInfoLine(
                            card,
                            "بررسی پاسخ دامنه‌ها",
                            YELLOW
                    );

                    addDomainLine(
                            card,
                            "api.telegram.org",
                            r.api
                    );

                    addDomainLine(
                            card,
                            "t.me",
                            r.tme
                    );

                    addDomainLine(
                            card,
                            "telegram.org",
                            r.telegram
                    );

                    addDivider(card);

                    addInfoLine(
                            card,
                            "اتصال امن HTTPS",
                            YELLOW
                    );

                    addHttpsLine(
                            card,
                            "api.telegram.org",
                            r.apiHttps
                    );

                    addHttpsLine(
                            card,
                            "t.me",
                            r.tmeHttps
                    );

                    addHttpsLine(
                            card,
                            "telegram.org",
                            r.telegramHttps
                    );

                    addDivider(card);

                    if (r.isGreen()) {

                        addInfoLine(
                                card,
                                "وضعیت نهایی: اتصال آزمایشی موفق",
                                GREEN
                        );

                        addInfoLine(
                                card,
                                "UDP و اتصال امن API تلگرام موفق بودند.",
                                GREEN
                        );

                    } else if (r.isComplete()) {

                        addInfoLine(
                                card,
                                "وضعیت نهایی: شرایط سبز شدن کامل نیست",
                                r.hasAnyHttpsSuccess() ? YELLOW : RED
                        );

                    } else {

                        addInfoLine(
                                card,
                                "نتیجه آزمایش کامل نیست",
                                GRAY
                        );
                    }

                    if (r.bothOk()) {

                        addInfoLine(
                                card,
                                "میانگین UDP و TCP: "
                                        + r.averagePing() + " ms",
                                GREEN
                        );
                    }
                }
            }
        }
    }

    private int getDnsColor(DnsResult r) {

        if (r == null) return WHITE;

        if (r.isGreen()) return GREEN;

        if (r.isComplete() && !r.hasAnyHttpsSuccess()) {
            return RED;
        }

        return YELLOW;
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
        text.setTextSize(12);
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
                    protocol + ": پاسخ دریافت شد | "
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

        if (result == 1) {

            addInfoLine(
                    parent,
                    domain + ": پاسخ DNS دریافت شد",
                    GREEN
            );

        } else if (result == 0) {

            addInfoLine(
                    parent,
                    domain + ": پاسخ مناسب دریافت نشد",
                    RED
            );

        } else {

            addInfoLine(
                    parent,
                    domain + ": آزمایش نشده",
                    GRAY
            );
        }
    }

    private void addHttpsLine(
            LinearLayout parent,
            String domain,
            int result) {

        if (result == 1) {

            addInfoLine(
                    parent,
                    domain + ": اتصال امن موفق",
                    GREEN
            );

        } else if (result == 0) {

            addInfoLine(
                    parent,
                    domain + ": اتصال امن ناموفق",
                    RED
            );

        } else {

            addInfoLine(
                    parent,
                    domain + ": آزمایش نشده",
                    GRAY
            );
        }
    }

    private int getRank(DnsResult r) {

        if (r == null) return 4;

        if (r.isGreen()) return 0;

        if (r.hasAnyHttpsSuccess()) return 1;

        if (r.isComplete()) return 2;

        return 3;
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

            if (ra != null && rb != null) {

                if (ra.bothOk() && rb.bothOk()) {
                    return Long.compare(
                            ra.averagePing(),
                            rb.averagePing()
                    );
                }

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
                .setMessage("آیا می‌خواهی " + dns + " را حذف کنی؟")
                .setPositiveButton("حذف", (dialog, which) -> {

                    dnsList.remove(dns);
                    results.remove(dns);

                    if (dns.equals(expandedDns)) {
                        expandedDns = null;
                    }

                    saveDnsList();
                    saveResults();
                    updateInterface();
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
                        + "8.8.8.8:53\n"
                        + "1.1.1.1:53\n"
                        + "223.5.5.5"
        );

        input.setSingleLine(false);
        input.setMinLines(5);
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
                "(?i)^(udp|tcp)://",
                ""
        );

        if (dns.matches(
                "^(\\d{1,3}\\.){3}\\d{1,3}:53$")) {

            dns = dns.substring(0, dns.length() - 3);
        }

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

    private void startScanAll() {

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

        statusText.setText("اسکن همه DNSها شروع شد...");

        ArrayList<String> targets = new ArrayList<>(dnsList);

        executor.execute(() -> {

            int completed = 0;

            for (String dns : targets) {

                if (stopRequested) break;

                DnsResult result = scanDns(dns);

                if (stopRequested) break;

                final DnsResult finalResult = result;

                runOnUiThread(() -> {

                    results.put(dns, finalResult);
                    saveResults();
                    updateInterface();
                });

                completed++;

                final int current = completed;

                runOnUiThread(() -> {

                    statusText.setText(
                            "اسکن: " + current
                                    + " از " + targets.size()
                    );
                });
            }

            finishScan();
        });
    }

    private void startSingleScan(String dns) {

        if (scanning) {

            Toast.makeText(
                    this,
                    "ابتدا اسکن فعلی تمام شود یا متوقفش کن",
                    Toast.LENGTH_SHORT
            ).show();

            return;
        }

        scanning = true;
        stopRequested = false;

        scanButton.setEnabled(false);
        stopButton.setEnabled(true);

        statusText.setText("در حال اسکن " + dns);

        expandedDns = dns;

        updateInterface();

        executor.execute(() -> {

            DnsResult result = scanDns(dns);

            if (!stopRequested) {

                runOnUiThread(() -> {

                    results.put(dns, result);

                    saveResults();
                    updateInterface();
                });
            }

            finishScan();
        });
    }

    private void finishScan() {

        runOnUiThread(() -> {

            scanning = false;

            scanButton.setEnabled(true);
            stopButton.setEnabled(false);

            statusText.setText(
                    stopRequested
                            ? "اسکن متوقف شد."
                            : "اسکن به پایان رسید."
            );

            saveResults();
            updateInterface();
        });
    }

    private DnsResult scanDns(String dns) {

        DnsResult r = new DnsResult();

        if (stopRequested) return r;

        r.udp = testUdp(dns);

        if (stopRequested) return r;

        r.tcp = testTcp(dns);

        if (stopRequested) return r;

        r.api = testDomain(dns, TELEGRAM_DOMAINS[0]);

        if (stopRequested) return r;

        r.tme = testDomain(dns, TELEGRAM_DOMAINS[1]);

        if (stopRequested) return r;

        r.telegram = testDomain(dns, TELEGRAM_DOMAINS[2]);

        if (stopRequested) return r;

        r.apiHttps = testHttpsDomain(
                dns,
                TELEGRAM_DOMAINS[0]
        );

        if (stopRequested) return r;

        r.tmeHttps = testHttpsDomain(
                dns,
                TELEGRAM_DOMAINS[1]
        );

        if (stopRequested) return r;

        r.telegramHttps = testHttpsDomain(
                dns,
                TELEGRAM_DOMAINS[2]
        );

        r.telegramConnection = r.apiHttps;

        return r;
    }

    private long testUdp(String dns) {

        return testUdpQuery(dns, "example.com");
    }

    private long testUdpQuery(
            String dns,
            String domain) {

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress address = InetAddress.getByName(dns);

            byte[] query = createDnsQuery(domain);

            socket.setSoTimeout(TIMEOUT);

            long start = System.currentTimeMillis();

            DatagramPacket request = new DatagramPacket(
                    query,
                    query.length,
                    address,
                    53
            );

            socket.send(request);

            byte[] buffer = new byte[2048];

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
            ) && hasDnsAnswers(
                    response.getData(),
                    response.getLength()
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
                    TIMEOUT
            );

            socket.setSoTimeout(TIMEOUT);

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
            ) && hasDnsAnswers(
                    response,
                    response.length
            );

            return valid ? elapsed : -1;

        } catch (Exception e) {
            return -1;
        }
    }

    private int testDomain(String dns, String domain) {

        ArrayList<String> ips = resolveARecords(dns, domain);

        return ips.isEmpty() ? 0 : 1;
    }

    private int testHttpsDomain(String dns, String domain) {

        if (stopRequested) return -1;

        ArrayList<String> ips = resolveARecords(dns, domain);

        if (ips.isEmpty()) return 0;

        int tested = 0;

        for (String ip : ips) {

            if (stopRequested) return -1;

            if (tested >= MAX_IPS_PER_DOMAIN) break;

            tested++;

            for (int attempt = 0;
                 attempt < HTTPS_RETRIES;
                 attempt++) {

                if (stopRequested) return -1;

                if (testTelegramHttps(ip, domain) == 1) {
                    return 1;
                }
            }
        }

        return 0;
    }

    private ArrayList<String> resolveARecords(
            String dns,
            String domain) {

        ArrayList<String> addresses = new ArrayList<>();

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress dnsAddress = InetAddress.getByName(dns);

            byte[] query = createDnsQuery(domain);

            socket.setSoTimeout(TIMEOUT);

            DatagramPacket request = new DatagramPacket(
                    query,
                    query.length,
                    dnsAddress,
                    53
            );

            socket.send(request);

            byte[] buffer = new byte[4096];

            DatagramPacket response = new DatagramPacket(
                    buffer,
                    buffer.length
            );

            socket.receive(response);

            int length = response.getLength();
            byte[] data = response.getData();

            if (!isValidDnsResponse(data, length, query)) {
                return addresses;
            }

            int flags =
                    ((data[2] & 0xFF) << 8)
                            | (data[3] & 0xFF);

            if ((flags & 0x000F) != 0) {
                return addresses;
            }

            int questionCount =
                    ((data[4] & 0xFF) << 8)
                            | (data[5] & 0xFF);

            int answerCount =
                    ((data[6] & 0xFF) << 8)
                            | (data[7] & 0xFF);

            int pos = 12;

            for (int i = 0; i < questionCount; i++) {

                pos = skipDnsName(data, pos, length);

                if (pos < 0 || pos + 4 > length) {
                    return addresses;
                }

                pos += 4;
            }

            for (int i = 0; i < answerCount; i++) {

                pos = skipDnsName(data, pos, length);

                if (pos < 0 || pos + 10 > length) {
                    break;
                }

                int type =
                        ((data[pos] & 0xFF) << 8)
                                | (data[pos + 1] & 0xFF);

                int recordClass =
                        ((data[pos + 2] & 0xFF) << 8)
                                | (data[pos + 3] & 0xFF);

                int dataLength =
                        ((data[pos + 8] & 0xFF) << 8)
                                | (data[pos + 9] & 0xFF);

                pos += 10;

                if (pos + dataLength > length) {
                    break;
                }

                if (type == 1
                        && recordClass == 1
                        && dataLength == 4) {

                    String ip =
                            (data[pos] & 0xFF) + "."
                                    + (data[pos + 1] & 0xFF) + "."
                                    + (data[pos + 2] & 0xFF) + "."
                                    + (data[pos + 3] & 0xFF);

                    if (!addresses.contains(ip)) {
                        addresses.add(ip);
                    }
                }

                pos += dataLength;
            }

        } catch (Exception ignored) {
        }

        return addresses;
    }

    private int skipDnsName(
            byte[] data,
            int pos,
            int length) {

        while (pos < length) {

            int value = data[pos] & 0xFF;

            if (value == 0) {
                return pos + 1;
            }

            if ((value & 0xC0) == 0xC0) {

                if (pos + 1 >= length) return -1;

                return pos + 2;
            }

            if ((value & 0xC0) != 0) return -1;

            pos++;

            if (pos + value > length) return -1;

            pos += value;
        }

        return -1;
    }

    private boolean hasDnsAnswers(
            byte[] data,
            int length) {

        if (data == null || length < 12) return false;

        int flags =
                ((data[2] & 0xFF) << 8)
                        | (data[3] & 0xFF);

        if ((flags & 0x000F) != 0) return false;

        int answerCount =
                ((data[6] & 0xFF) << 8)
                        | (data[7] & 0xFF);

        return answerCount > 0;
    }

    private int testTelegramHttps(
            String ip,
            String hostname) {

        Socket rawSocket = null;
        SSLSocket sslSocket = null;

        try {

            rawSocket = new Socket();

            rawSocket.connect(
                    new InetSocketAddress(
                            InetAddress.getByName(ip),
                            443
                    ),
                    TIMEOUT
            );

            rawSocket.setSoTimeout(TIMEOUT);

            SSLSocketFactory factory =
                    (SSLSocketFactory)
                            SSLSocketFactory.getDefault();

            sslSocket = (SSLSocket) factory.createSocket(
                    rawSocket,
                    hostname,
                    443,
                    true
            );

            sslSocket.setSoTimeout(TIMEOUT);

            javax.net.ssl.SSLParameters parameters =
                    sslSocket.getSSLParameters();

            parameters.setEndpointIdentificationAlgorithm("HTTPS");

            if (android.os.Build.VERSION.SDK_INT >= 24) {

                ArrayList<javax.net.ssl.SNIServerName> names =
                        new ArrayList<>();

                names.add(
                        new javax.net.ssl.SNIHostName(hostname)
                );

                parameters.setServerNames(names);
            }

            sslSocket.setSSLParameters(parameters);

            // بررسی TLS و اعتبار گواهی
            sslSocket.startHandshake();

            // تکمیل اتصال HTTPS با درخواست سبک
            String request =
                    "HEAD / HTTP/1.1\r\n"
                            + "Host: " + hostname + "\r\n"
                            + "Connection: close\r\n"
                            + "User-Agent: DNSAnalyzer\r\n"
                            + "\r\n";

            sslSocket.getOutputStream().write(
                    request.getBytes(StandardCharsets.US_ASCII)
            );

            sslSocket.getOutputStream().flush();

            // موفقیت TLS و اعتبارسنجی نام سرور معیار اصلی است.
            // بعضی سرورها ممکن است پاسخ HTTP را دیرتر ارسال کنند.
            return 1;

        } catch (Exception e) {

            return 0;

        } finally {

            try {
                if (sslSocket != null) {
                    sslSocket.close();
                } else if (rawSocket != null) {
                    rawSocket.close();
                }
            } catch (Exception ignored) {
            }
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
