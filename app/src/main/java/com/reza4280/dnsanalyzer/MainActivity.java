
package com.reza4280.dnsanalyzer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.GestureDetector;
import android.view.Gravity;
import android.view.MotionEvent;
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
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class MainActivity extends Activity {

    private final ArrayList<String> dnsList = new ArrayList<>();
    private final HashMap<String, DnsResult> results = new HashMap<>();
    private final Set<String> pinnedDns = new HashSet<>();

    // حداکثر چهار DNS هم‌زمان آزمایش می‌شوند.
    private final ExecutorService scanExecutor =
            Executors.newFixedThreadPool(4);

    // مدیریت اسکن کلی و تکی جدا از کارگرهای اسکن
    private final ExecutorService coordinator =
            Executors.newSingleThreadExecutor();

    private SharedPreferences preferences;

    private LinearLayout dnsContainer;
    private TextView statusText;
    private TextView summaryText;
    private Button scanButton;
    private Button stopButton;

    private volatile boolean scanning = false;
    private volatile boolean stopRequested = false;

    private String expandedDns = null;

    private static final int TIMEOUT = 1300;

    private static final int GREEN = 0xFF4CAF50;
    private static final int RED = 0xFFF44336;
    private static final int YELLOW = 0xFFFFD54F;
    private static final int WHITE = 0xFFFFFFFF;
    private static final int GRAY = 0xFFAAAAAA;
    private static final int BLUE = 0xFF2196F3;

    private static final String[] TELEGRAM_DOMAINS = {
            "api.telegram.org",
            "t.me",
            "telegram.org"
    };

    private static final String[] DEFAULT_DNS = {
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

    private static class DnsResult {
        long udp = -1;
        long tcp = -1;

        int api = -1;
        int tme = -1;
        int telegram = -1;

        int repeatDomains = 0;
        int reachableDomains = 0;

        double averageDnsTime = -1;

        int score = 0;
        boolean cancelled = false;

        int domainCount() {
            int n = 0;
            if (api == 1) n++;
            if (tme == 1) n++;
            if (telegram == 1) n++;
            return n;
        }
    }

    private static class QueryResult {
        byte[] data;
        long time;
        boolean ok;

        QueryResult(byte[] data, long time, boolean ok) {
            this.data = data;
            this.time = time;
            this.ok = ok;
        }
    }

    private static class DomainResult {
        ArrayList<String> ips = new ArrayList<>();
        long time = -1;
        boolean ok;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        preferences = getSharedPreferences(
                "dns_storage", MODE_PRIVATE
        );

        loadData();
        buildInterface();
        updateInterface();
    }

    private int dp(float value) {
        return (int) (value *
                getResources().getDisplayMetrics().density + 0.5f);
    }

    // ---------------- ذخیره اطلاعات ----------------

    private void loadData() {

        String saved = preferences.getString("dns_list", null);

        if (saved != null && !saved.isEmpty()) {
            for (String item : saved.split("\n")) {
                String dns = normalizeDns(item);

                if (isValidIp(dns) && !dnsList.contains(dns)) {
                    dnsList.add(dns);
                }
            }
        } else {
            Collections.addAll(dnsList, DEFAULT_DNS);
            saveDnsList();
        }

        String savedPins = preferences.getString("pinned_dns", "");

        if (savedPins != null && !savedPins.isEmpty()) {
            for (String item : savedPins.split("\n")) {
                String dns = normalizeDns(item);
                if (isValidIp(dns)) {
                    pinnedDns.add(dns);
                }
            }
        }

        pinnedDns.retainAll(dnsList);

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

    private void savePinnedDns() {
        StringBuilder saved = new StringBuilder();

        for (String dns : dnsList) {
            if (pinnedDns.contains(dns)) {
                saved.append(dns).append("\n");
            }
        }

        preferences.edit()
                .putString("pinned_dns", saved.toString())
                .apply();
    }

    private void saveResults() {

        StringBuilder saved = new StringBuilder();

        synchronized (results) {
            for (Map.Entry<String, DnsResult> entry
                    : results.entrySet()) {

                DnsResult r = entry.getValue();

                saved.append(entry.getKey())
                        .append(";").append(r.udp)
                        .append(";").append(r.tcp)
                        .append(";").append(r.api)
                        .append(";").append(r.tme)
                        .append(";").append(r.telegram)
                        .append(";").append(r.repeatDomains)
                        .append(";").append(r.reachableDomains)
                        .append(";").append(r.averageDnsTime)
                        .append(";").append(r.score)
                        .append("\n");
            }
        }

        preferences.edit()
                .putString("last_results", saved.toString())
                .apply();
    }

    private void loadResults() {

        String saved = preferences.getString("last_results", "");

        if (saved == null || saved.isEmpty()) return;

        for (String line : saved.split("\n")) {

            String[] p = line.split(";", -1);

            try {
                if (p.length < 3) continue;

                DnsResult r = new DnsResult();

                r.udp = Long.parseLong(p[1]);
                r.tcp = Long.parseLong(p[2]);

                if (p.length >= 6) {
                    r.api = Integer.parseInt(p[3]);
                    r.tme = Integer.parseInt(p[4]);
                    r.telegram = Integer.parseInt(p[5]);
                }

                if (p.length >= 8) {
                    r.repeatDomains = Integer.parseInt(p[6]);
                    r.reachableDomains = Integer.parseInt(p[7]);
                }

                if (p.length >= 9) {
                    r.averageDnsTime = Double.parseDouble(p[8]);
                }

                if (p.length >= 10) {
                    r.score = Integer.parseInt(p[9]);
                }

                if (dnsList.contains(p[0])) {
                    results.put(p[0], r);
                }

            } catch (Exception ignored) {
            }
        }
    }

    // ---------------- رابط کاربری ----------------

    private void buildInterface() {

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(14), dp(12), dp(14), dp(12));
        root.setBackgroundColor(0xFF101010);

        TextView title = new TextView(this);
        title.setText("DNSAnalyzer");
        title.setTextSize(25);
        title.setTextColor(YELLOW);
        title.setTypeface(null, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, dp(10), 0, dp(12));
        root.addView(title);

        TextView description = new TextView(this);
        description.setText(
                "بررسی DNS و سازگاری تخمینی با دسترسی تلگرام"
        );
        description.setTextColor(WHITE);
        description.setTextSize(13);
        description.setGravity(Gravity.CENTER);
        root.addView(description);

        addSpace(root, 12);

        Button addButton = createButton("افزودن DNS");
        addButton.setBackgroundColor(0xFF424242);

        root.addView(addButton,
                new LinearLayout.LayoutParams(-1, dp(40)));

        addSpace(root, 7);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);

        scanButton = createButton("اسکن همه DNSها");
        scanButton.setBackgroundColor(GREEN);
        scanButton.setTextColor(Color.BLACK);

        stopButton = createButton("توقف اسکن");
        stopButton.setBackgroundColor(RED);
        stopButton.setEnabled(false);

        actions.addView(scanButton,
                new LinearLayout.LayoutParams(0, dp(42), 1));

        View gap = new View(this);
        actions.addView(gap,
                new LinearLayout.LayoutParams(dp(8), 1));

        actions.addView(stopButton,
                new LinearLayout.LayoutParams(0, dp(42), 1));

        root.addView(actions);

        addSpace(root, 8);

        statusText = new TextView(this);
        statusText.setText("آماده اسکن");
        statusText.setTextColor(YELLOW);
        statusText.setTextSize(13);
        statusText.setGravity(Gravity.CENTER);
        root.addView(statusText);

        summaryText = new TextView(this);
        summaryText.setTextColor(GRAY);
        summaryText.setTextSize(12);
        summaryText.setGravity(Gravity.CENTER);
        root.addView(summaryText);

        addSpace(root, 7);

        TextView note = new TextView(this);
        note.setText(
                "درصد، امتیاز آزمایشی است و تضمین اتصال واقعی تلگرام نیست."
        );
        note.setTextColor(GRAY);
        note.setTextSize(11);
        note.setGravity(Gravity.CENTER);
        root.addView(note);

        addSpace(root, 8);

        ScrollView scrollView = new ScrollView(this);

        dnsContainer = new LinearLayout(this);
        dnsContainer.setOrientation(LinearLayout.VERTICAL);

        scrollView.addView(dnsContainer);

        root.addView(
                scrollView,
                new LinearLayout.LayoutParams(-1, 0, 1)
        );

        setContentView(root);

        addButton.setOnClickListener(v -> showAddDialog());

        scanButton.setOnClickListener(v -> startScanAll());

        stopButton.setOnClickListener(v -> {
            stopRequested = true;
            statusText.setText("در حال متوقف کردن اسکن...");
        });
    }

    private void addSpace(LinearLayout parent, int height) {
        View v = new View(this);
        parent.addView(v,
                new LinearLayout.LayoutParams(1, dp(height)));
    }

    private Button createButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setAllCaps(false);
        b.setTextColor(WHITE);
        b.setMinHeight(dp(36));
        b.setMinimumHeight(dp(36));
        b.setMinWidth(dp(55));
        b.setPadding(dp(9), 0, dp(9), 0);
        return b;
    }

    private Button createSmallButton(String label) {
        Button b = createButton(label);
        b.setTextSize(11);
        b.setMinHeight(dp(36));
        b.setMinimumHeight(dp(36));
        b.setMinWidth(dp(55));
        return b;
    }

    private void updateInterface() {

        if (dnsContainer == null) return;

        sortDnsList();
        dnsContainer.removeAllViews();

        int greenCount = 0;
        int yellowCount = 0;
        int redCount = 0;

        for (String dns : dnsList) {

            DnsResult r;

            synchronized (results) {
                r = results.get(dns);
            }

            if (r != null) {
                if (r.score >= 75) greenCount++;
                else if (r.score >= 45) yellowCount++;
                else redCount++;
            }

            addDnsCard(dns, r);
        }

        summaryText.setText(
                "DNSها: " + dnsList.size()
                        + " | سبز: " + greenCount
                        + " | زرد: " + yellowCount
                        + " | قرمز: " + redCount
        );
    }

    private void addDnsCard(String dns, DnsResult r) {

        boolean expanded = dns.equals(expandedDns);
        boolean pinned = pinnedDns.contains(dns);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));

        GradientDrawable background = new GradientDrawable();
        background.setColor(0xFF202020);
        background.setCornerRadius(dp(15));
        card.setBackground(background);

        LinearLayout.LayoutParams cardParams =
                new LinearLayout.LayoutParams(-1, -2);

        cardParams.setMargins(0, dp(5), 0, dp(5));
        dnsContainer.addView(card, cardParams);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView address = new TextView(this);
        address.setText((pinned ? "📌 " : "") + dns);
        address.setTextSize(16);
        address.setTypeface(null, Typeface.BOLD);
        address.setTextColor(getDnsColor(r));

        header.addView(address,
                new LinearLayout.LayoutParams(0, dp(38), 1));

        TextView score = new TextView(this);
        score.setText(r == null ? "--%" : r.score + "%");
        score.setTextSize(19);
        score.setTypeface(null, Typeface.BOLD);
        score.setGravity(Gravity.CENTER);
        score.setTextColor(getDnsColor(r));

        header.addView(score,
                new LinearLayout.LayoutParams(dp(72), dp(38)));

        card.addView(header);

        TextView status = new TextView(this);
        status.setText(getStatus(r));
        status.setTextColor(getDnsColor(r));
        status.setTextSize(12);
        card.addView(status);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);

        Button scan = createSmallButton("اسکن");
        scan.setBackgroundColor(BLUE);
        scan.setEnabled(!scanning);
        scan.setOnClickListener(v -> startSingleScan(dns));

        Button copy = createSmallButton("کپی");
        copy.setBackgroundColor(0xFF555555);
        copy.setOnClickListener(v -> copyDns(dns));

        Button delete = createSmallButton("حذف");
        delete.setBackgroundColor(0xFF8B3030);
        delete.setOnClickListener(v -> confirmDelete(dns));

        buttons.addView(scan,
                new LinearLayout.LayoutParams(0, dp(38), 1));

        buttons.addView(copy,
                new LinearLayout.LayoutParams(0, dp(38), 1));

        buttons.addView(delete,
                new LinearLayout.LayoutParams(0, dp(38), 1));

        card.addView(buttons);

        TextView hint = new TextView(this);
        hint.setText(
                expanded
                        ? "بستن جزئیات ▲"
                        : "جزئیات ▼  |  برای پین کردن به چپ بکش"
        );
        hint.setTextColor(GRAY);
        hint.setTextSize(11);
        hint.setPadding(0, dp(7), 0, dp(2));
        card.addView(hint);

        View.OnClickListener toggle = v -> {
            expandedDns = expanded ? null : dns;
            updateInterface();
        };

        // لمس معمولی: نمایش جزئیات
        // کشیدن به چپ: پین یا برداشتن پین
        attachCardGesture(address, dns);
        attachCardGesture(score, dns);
        attachCardGesture(hint, dns);
        attachCardGesture(status, dns);
        attachCardGesture(header, dns);

        if (expanded) {
            addDivider(card);
            addDetails(card, r);
        }
    }

    private void attachCardGesture(View view, String dns) {

        GestureDetector detector = new GestureDetector(
                this,
                new GestureDetector.SimpleOnGestureListener() {

                    @Override
                    public boolean onDown(MotionEvent e) {
                        return true;
                    }

                    @Override
                    public boolean onSingleTapUp(MotionEvent e) {
                        if (dns.equals(expandedDns)) {
                            expandedDns = null;
                        } else {
                            expandedDns = dns;
                        }

                        updateInterface();
                        return true;
                    }

                    @Override
                    public boolean onFling(
                            MotionEvent e1,
                            MotionEvent e2,
                            float velocityX,
                            float velocityY) {

                        float dx = e2.getX() - e1.getX();
                        float dy = e2.getY() - e1.getY();

                        if (dx < -dp(65)
                                && Math.abs(dx) > Math.abs(dy) * 1.3f) {

                            showPinDialog(dns);
                            return true;
                        }

                        return false;
                    }
                }
        );

        view.setOnTouchListener((v, event) ->
                detector.onTouchEvent(event));
    }

    private void showPinDialog(String dns) {

        boolean isPinned = pinnedDns.contains(dns);

        new AlertDialog.Builder(this)
                .setTitle(isPinned ? "برداشتن پین" : "پین کردن DNS")
                .setMessage(
                        isPinned
                                ? "این DNS از بالای فهرست خارج شود؟"
                                : "این DNS همیشه بالای فهرست نمایش داده شود؟"
                )
                .setPositiveButton(
                        isPinned ? "برداشتن پین" : "پین کردن",
                        (dialog, which) -> {

                            if (isPinned) {
                                pinnedDns.remove(dns);
                                toast("پین برداشته شد");
                            } else {
                                pinnedDns.add(dns);
                                toast("DNS پین شد");
                            }

                            savePinnedDns();
                            updateInterface();
                        }
                )
                .setNegativeButton("لغو", null)
                .show();
    }

    private String getStatus(DnsResult r) {

        if (r == null) return "هنوز آزمایش نشده";

        if (r.score >= 75) return "مناسب بر اساس آزمایش‌ها";

        if (r.score >= 45) return "وضعیت متوسط یا نامطمئن";

        return "نتیجه ضعیف";
    }

    private int getDnsColor(DnsResult r) {

        if (r == null) return WHITE;
        if (r.score >= 75) return GREEN;
        if (r.score >= 45) return YELLOW;

        return RED;
    }

    private void addDetails(LinearLayout card, DnsResult r) {

        if (r == null) {
            addInfo(card, "هنوز آزمایش نشده است", GRAY);
            return;
        }

        addInfo(card, "امتیاز سازگاری تخمینی: "
                + r.score + " از 100", getDnsColor(r));

        addDivider(card);

        addInfo(card, "آزمایش DNS", YELLOW);

        addProtocol(card, "UDP", r.udp);
        addProtocol(card, "TCP", r.tcp);

        addInfo(card, "دامنه‌های پاسخ‌داده‌شده: "
                + r.domainCount() + " از 3", WHITE);

        addDomain(card, "api.telegram.org", r.api);
        addDomain(card, "t.me", r.tme);
        addDomain(card, "telegram.org", r.telegram);

        addInfo(card, "پایداری پاسخ تکراری: "
                + r.repeatDomains + " از 3", WHITE);

        addInfo(card, "دسترسی TCP به پورت 443: "
                + r.reachableDomains + " از 3", WHITE);

        if (r.averageDnsTime >= 0) {
            addInfo(card, "میانگین زمان پاسخ DNS: "
                    + String.format("%.0f", r.averageDnsTime)
                    + " ms", WHITE);
        }

        addDivider(card);

        addInfo(card,
                "این درصد تضمین اتصال خود برنامه تلگرام نیست.",
                YELLOW);
    }

    private void addProtocol(
            LinearLayout parent, String name, long time) {

        if (time >= 0) {
            addInfo(parent,
                    name + ": موفق | " + time + " ms",
                    GREEN);
        } else {
            addInfo(parent, name + ": ناموفق", RED);
        }
    }

    private void addDomain(
            LinearLayout parent, String name, int value) {

        if (value == 1) {
            addInfo(parent, name + ": پاسخ معتبر دریافت شد", GREEN);
        } else if (value == 0) {
            addInfo(parent, name + ": پاسخ معتبر دریافت نشد", RED);
        } else {
            addInfo(parent, name + ": آزمایش نشده", GRAY);
        }
    }

    private void addInfo(
            LinearLayout parent, String message, int color) {

        TextView t = new TextView(this);
        t.setText(message);
        t.setTextColor(color);
        t.setTextSize(12);
        t.setPadding(0, dp(4), 0, dp(4));
        parent.addView(t);
    }

    private void addDivider(LinearLayout parent) {

        View line = new View(this);
        line.setBackgroundColor(0xFF444444);

        LinearLayout.LayoutParams p =
                new LinearLayout.LayoutParams(-1, dp(1));

        p.setMargins(0, dp(7), 0, dp(7));
        parent.addView(line, p);
    }

    // ---------------- مرتب‌سازی ----------------

    private void sortDnsList() {

        Collections.sort(dnsList, (a, b) -> {

            boolean pa = pinnedDns.contains(a);
            boolean pb = pinnedDns.contains(b);

            // DNS پین‌شده همیشه بالاتر است.
            if (pa != pb) {
                return pa ? -1 : 1;
            }

            DnsResult ra;
            DnsResult rb;

            synchronized (results) {
                ra = results.get(a);
                rb = results.get(b);
            }

            int sa = ra == null ? -1 : ra.score;
            int sb = rb == null ? -1 : rb.score;

            if (sa != sb) {
                return Integer.compare(sb, sa);
            }

            long ta = ra == null ? Long.MAX_VALUE
                    : (long) ra.averageDnsTime;

            long tb = rb == null ? Long.MAX_VALUE
                    : (long) rb.averageDnsTime;

            return Long.compare(ta, tb);
        });
    }

    // ---------------- افزودن و حذف ----------------

    private void showAddDialog() {

        EditText input = new EditText(this);

        input.setInputType(
                InputType.TYPE_CLASS_TEXT
                        | InputType.TYPE_TEXT_FLAG_MULTI_LINE
        );

        input.setSingleLine(false);
        input.setMinLines(4);
        input.setGravity(Gravity.TOP);
        input.setHint("هر DNS را در یک خط وارد کن");

        new AlertDialog.Builder(this)
                .setTitle("افزودن DNS")
                .setView(input)
                .setPositiveButton("افزودن", (dialog, which) -> {

                    String[] items = input.getText()
                            .toString()
                            .split("[\\s,;]+");

                    int added = 0;
                    int invalid = 0;

                    for (String item : items) {

                        String dns = normalizeDns(item);

                        if (dns.isEmpty()) continue;

                        if (!isValidIp(dns)) {
                            invalid++;
                            continue;
                        }

                        if (!dnsList.contains(dns)) {
                            dnsList.add(dns);
                            added++;
                        }
                    }

                    saveDnsList();
                    updateInterface();

                    toast("اضافه شد: " + added
                            + " | نامعتبر: " + invalid);
                })
                .setNegativeButton("لغو", null)
                .show();
    }

    private String normalizeDns(String dns) {

        if (dns == null) return "";

        dns = dns.trim();

        dns = dns.replaceFirst(
                "(?i)^(udp|tcp)://", ""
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
                int n = Integer.parseInt(part);
                if (n < 0 || n > 255) return false;
            } catch (Exception e) {
                return false;
            }
        }

        return true;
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
            toast("DNS کپی شد");
        }
    }

    private void confirmDelete(String dns) {

        new AlertDialog.Builder(this)
                .setTitle("حذف DNS")
                .setMessage("آیا می‌خواهی " + dns + " را حذف کنی؟")
                .setPositiveButton("حذف", (dialog, which) -> {

                    dnsList.remove(dns);
                    pinnedDns.remove(dns);

                    synchronized (results) {
                        results.remove(dns);
                    }

                    if (dns.equals(expandedDns)) {
                        expandedDns = null;
                    }

                    saveDnsList();
                    savePinnedDns();
                    saveResults();
                    updateInterface();
                })
                .setNegativeButton("لغو", null)
                .show();
    }

    // ---------------- اسکن DNS ----------------

    private void startScanAll() {

        if (scanning) {
            toast("اسکن در حال انجام است");
            return;
        }

        if (dnsList.isEmpty()) {
            toast("فهرست DNS خالی است");
            return;
        }

        scanning = true;
        stopRequested = false;
        expandedDns = null;

        synchronized (results) {
            results.clear();
        }

        scanButton.setEnabled(false);
        stopButton.setEnabled(true);

        statusText.setText("اسکن DNSها شروع شد...");
        updateInterface();

        ArrayList<String> targets = new ArrayList<>(dnsList);

        coordinator.execute(() -> {

            ArrayList<Future<DnsResult>> futures =
                    new ArrayList<>();

            try {

                // ارسال کارها به چهار کارگر
                for (String dns : targets) {
                    futures.add(scanExecutor.submit(
                            () -> scanDns(dns)
                    ));
                }

                int completed = 0;

                for (int i = 0; i < futures.size(); i++) {

                    if (stopRequested) break;

                    DnsResult result;

                    try {
                        result = futures.get(i).get();
                    } catch (Exception e) {
                        completed++;
                        continue;
                    }

                    String dns = targets.get(i);

                    if (!stopRequested && result != null
                            && !result.cancelled) {

                        synchronized (results) {
                            results.put(dns, result);
                        }

                        saveResults();
                    }

                    completed++;

                    final int count = completed;

                    runOnUiThread(() -> {
                        if (!isFinishing()) {
                            statusText.setText(
                                    "بررسی‌شده: " + count
                                            + " از " + targets.size()
                            );
                            updateInterface();
                        }
                    });
                }

            } catch (Exception ignored) {

            } finally {

                if (stopRequested) {
                    for (Future<DnsResult> future : futures) {
                        future.cancel(true);
                    }
                }

                runOnUiThread(this::finishScanUi);
            }
        });
    }

    private void startSingleScan(String dns) {

        if (scanning) {
            toast("ابتدا اسکن فعلی تمام شود یا متوقفش کن");
            return;
        }

        scanning = true;
        stopRequested = false;

        scanButton.setEnabled(false);
        stopButton.setEnabled(true);

        statusText.setText("در حال بررسی " + dns);

        coordinator.execute(() -> {

            Future<DnsResult> future =
                    scanExecutor.submit(() -> scanDns(dns));

            try {

                DnsResult result = future.get();

                if (!stopRequested && result != null
                        && !result.cancelled) {

                    synchronized (results) {
                        results.put(dns, result);
                    }

                    saveResults();
                }

            } catch (Exception ignored) {

            } finally {

                runOnUiThread(() -> {
                    expandedDns = dns;
                    finishScanUi();
                });
            }
        });
    }

    private void finishScanUi() {

        scanning = false;

        if (scanButton != null) {
            scanButton.setEnabled(true);
        }

        if (stopButton != null) {
            stopButton.setEnabled(false);
        }

        if (statusText != null) {
            statusText.setText(
                    stopRequested
                            ? "اسکن متوقف شد"
                            : "اسکن به پایان رسید"
            );
        }

        saveResults();
        updateInterface();
    }

    // ---------------- تست‌های DNS ----------------

    private DnsResult scanDns(String dns) {

        DnsResult r = new DnsResult();

        if (stopRequested || Thread.currentThread().isInterrupted()) {
            r.cancelled = true;
            return r;
        }

        long totalTime = 0;
        int timeCount = 0;

        QueryResult udp = queryUdp(dns, "example.com");

        if (udp.ok) {
            r.udp = udp.time;
            totalTime += udp.time;
            timeCount++;
        }

        if (stopRequested) {
            r.cancelled = true;
            return r;
        }

        QueryResult tcp = queryTcp(dns, "example.com");

        if (tcp.ok) {
            r.tcp = tcp.time;
            totalTime += tcp.time;
            timeCount++;
        }

        for (int i = 0; i < TELEGRAM_DOMAINS.length; i++) {

            if (stopRequested || Thread.currentThread().isInterrupted()) {
                r.cancelled = true;
                return r;
            }

            String domain = TELEGRAM_DOMAINS[i];

            DomainResult first = resolveDomain(dns, domain);

            if (first.ok) {
                setDomainResult(r, i, 1);
                totalTime += first.time;
                timeCount++;
            } else {
                setDomainResult(r, i, 0);
            }

            if (stopRequested) {
                r.cancelled = true;
                return r;
            }

            DomainResult second = resolveDomain(dns, domain);

            if (first.ok && second.ok) {
                r.repeatDomains++;
            }

            if (stopRequested) {
                r.cancelled = true;
                return r;
            }

            if (first.ok && !first.ips.isEmpty()) {
                String ip = first.ips.get(0);

                if (testTcp443(ip)) {
                    r.reachableDomains++;
                }
            }
        }

        if (timeCount > 0) {
            r.averageDnsTime = totalTime / (double) timeCount;
        }

        r.score = calculateScore(r);

        return r;
    }

    private void setDomainResult(
            DnsResult r, int index, int value) {

        if (index == 0) r.api = value;
        if (index == 1) r.tme = value;
        if (index == 2) r.telegram = value;
    }

    // امتیازدهی پیوسته‌تر با خروجی صحیح بین صفر تا صد
    private int calculateScore(DnsResult r) {

        double score = 0;

        // دامنه‌ها: حداکثر 30
        score += r.domainCount() * 10.0;

        // پایداری: حداکثر 15
        score += (r.repeatDomains / 3.0) * 15.0;

        // UDP: حداکثر 10
        if (r.udp >= 0) score += 10;

        // TCP DNS: حداکثر 10
        if (r.tcp >= 0) score += 10;

        // اتصال TCP به IPهای به‌دست‌آمده: حداکثر 25
        score += (r.reachableDomains / 3.0) * 25.0;

        // زمان پاسخ: حداکثر 10، با تغییر پیوسته
        if (r.averageDnsTime >= 0) {
            double latencyScore =
                    10.0 * (1.0 - r.averageDnsTime / 2000.0);

            score += Math.max(0, Math.min(10, latencyScore));
        }

        return Math.max(0, Math.min(100,
                (int) Math.round(score)));
    }

    private DomainResult resolveDomain(
            String dns, String domain) {

        DomainResult result = new DomainResult();

        QueryResult query = queryUdp(dns, domain);

        if (!query.ok) return result;

        result.ips = extractARecords(query.data);
        result.time = query.time;
        result.ok = !result.ips.isEmpty();

        return result;
    }

    private QueryResult queryUdp(
            String dns, String domain) {

        if (stopRequested) {
            return new QueryResult(null, -1, false);
        }

        long start = System.currentTimeMillis();

        try (DatagramSocket socket = new DatagramSocket()) {

            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery(domain);

            socket.setSoTimeout(TIMEOUT);

            DatagramPacket request = new DatagramPacket(
                    query, query.length, address, 53
            );

            socket.send(request);

            byte[] buffer = new byte[4096];

            DatagramPacket response =
                    new DatagramPacket(buffer, buffer.length);

            socket.receive(response);

            byte[] data = new byte[response.getLength()];

            System.arraycopy(
                    response.getData(),
                    response.getOffset(),
                    data,
                    0,
                    response.getLength()
            );

            long elapsed =
                    System.currentTimeMillis() - start;

            if (!isValidDnsResponse(data, query)) {
                return new QueryResult(null, -1, false);
            }

            return new QueryResult(data, elapsed, true);

        } catch (Exception e) {
            return new QueryResult(null, -1, false);
        }
    }

    private QueryResult queryTcp(
            String dns, String domain) {

        if (stopRequested) {
            return new QueryResult(null, -1, false);
        }

        long start = System.currentTimeMillis();

        try (Socket socket = new Socket()) {

            InetAddress address = InetAddress.getByName(dns);
            byte[] query = createDnsQuery(domain);

            socket.connect(
                    new InetSocketAddress(address, 53),
                    TIMEOUT
            );

            socket.setSoTimeout(TIMEOUT);

            DataOutputStream out =
                    new DataOutputStream(socket.getOutputStream());

            DataInputStream in =
                    new DataInputStream(socket.getInputStream());

            out.writeShort(query.length);
            out.write(query);
            out.flush();

            int length = in.readUnsignedShort();

            if (length < 12 || length > 4096) {
                return new QueryResult(null, -1, false);
            }

            byte[] response = new byte[length];
            in.readFully(response);

            long elapsed =
                    System.currentTimeMillis() - start;

            if (!isValidDnsResponse(response, query)) {
                return new QueryResult(null, -1, false);
            }

            return new QueryResult(response, elapsed, true);

        } catch (Exception e) {
            return new QueryResult(null, -1, false);
        }
    }

    private boolean testTcp443(String ip) {

        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return false;
        }

        try (Socket socket = new Socket()) {

            socket.connect(
                    new InetSocketAddress(ip, 443),
                    TIMEOUT
            );

            return socket.isConnected();

        } catch (Exception e) {
            return false;
        }
    }

    // ---------------- ساخت و بررسی DNS Query ----------------

    private byte[] createDnsQuery(String domain) {

        try {

            ByteArrayOutputStream bytes =
                    new ByteArrayOutputStream();

            DataOutputStream out =
                    new DataOutputStream(bytes);

            int id = (int) (System.nanoTime() & 0xFFFF);

            out.writeShort(id);
            out.writeShort(0x0100);
            out.writeShort(1);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(0);

            String[] labels = domain.split("\\.");

            for (String label : labels) {
                byte[] b = label.getBytes(StandardCharsets.US_ASCII);
                out.writeByte(b.length);
                out.write(b);
            }

            out.writeByte(0);
            out.writeShort(1);
            out.writeShort(1);

            out.flush();

            return bytes.toByteArray();

        } catch (Exception e) {
            return new byte[0];
        }
    }

    private boolean isValidDnsResponse(
            byte[] response, byte[] query) {

        if (response == null || query == null
                || response.length < 12 || query.length < 2) {
            return false;
        }

        int responseId =
                ((response[0] & 0xFF) << 8)
                        | (response[1] & 0xFF);

        int queryId =
                ((query[0] & 0xFF) << 8)
                        | (query[1] & 0xFF);

        int flags =
                ((response[2] & 0xFF) << 8)
                        | (response[3] & 0xFF);

        if (responseId != queryId) return false;
        if ((flags & 0x8000) == 0) return false;
        if ((flags & 0x000F) != 0) return false;

        return true;
    }

    // ---------------- استخراج IP ----------------

    private ArrayList<String> extractARecords(byte[] data) {

        ArrayList<String> ips = new ArrayList<>();

        try {

            if (data == null || data.length < 12) {
                return ips;
            }

            int flags = readShort(data, 2);

            if ((flags & 0x000F) != 0) return ips;

            int questions = readShort(data, 4);
            int answers = readShort(data, 6);

            int pos = 12;

            for (int i = 0; i < questions; i++) {

                pos = skipDnsName(data, pos);

                if (pos < 0 || pos + 4 > data.length) {
                    return ips;
                }

                pos += 4;
            }

            for (int i = 0; i < answers; i++) {

                pos = skipDnsName(data, pos);

                if (pos < 0 || pos + 10 > data.length) {
                    break;
                }

                int type = readShort(data, pos);
                int recordClass = readShort(data, pos + 2);
                int length = readShort(data, pos + 8);

                pos += 10;

                if (pos + length > data.length) break;

                if (type == 1 && recordClass == 1 && length == 4) {

                    String ip =
                            (data[pos] & 0xFF) + "."
                                    + (data[pos + 1] & 0xFF) + "."
                                    + (data[pos + 2] & 0xFF) + "."
                                    + (data[pos + 3] & 0xFF);

                    if (!ips.contains(ip)) {
                        ips.add(ip);
                    }
                }

                pos += length;
            }

        } catch (Exception ignored) {
        }

        return ips;
    }

    private int readShort(byte[] data, int position) {
        return ((data[position] & 0xFF) << 8)
                | (data[position + 1] & 0xFF);
    }

    private int skipDnsName(byte[] data, int pos) {

        while (pos < data.length) {

            int value = data[pos] & 0xFF;

            if (value == 0) return pos + 1;

            if ((value & 0xC0) == 0xC0) {
                if (pos + 1 >= data.length) return -1;
                return pos + 2;
            }

            if ((value & 0xC0) != 0) return -1;

            pos++;

            if (pos + value > data.length) return -1;

            pos += value;
        }

        return -1;
    }

    private void toast(String message) {
        Toast.makeText(this, message,
                Toast.LENGTH_SHORT).show();
    }

    @Override
    protected void onDestroy() {
        stopRequested = true;
        coordinator.shutdownNow();
        scanExecutor.shutdownNow();
        super.onDestroy();
    }
}
