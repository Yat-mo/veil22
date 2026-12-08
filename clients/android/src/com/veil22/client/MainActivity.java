package com.veil22.client;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;
    private static final int REQ_NOTIF = 1002;

    private static final int BG = Color.parseColor("#12151B");
    private static final int CARD = Color.parseColor("#1D222C");
    private static final int CARD_HI = Color.parseColor("#252C38");
    private static final int BORDER = Color.parseColor("#1FFFFFFF");
    private static final int MINT = Color.parseColor("#29D18F");
    private static final int BLUE = Color.parseColor("#6BB7FF");
    private static final int AMBER = Color.parseColor("#F5B83D");
    private static final int ROSE = Color.parseColor("#F05C61");
    private static final int TEXT = Color.parseColor("#F4F7FA");
    private static final int MUTED = Color.parseColor("#8A94A6");

    private NodeStore store;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private View statusDot;
    private TextView statusLabel;
    private TextView nodeTitleView;
    private TextView nodeMetaView;
    private TextView nodeHostView;
    private TextView powerBtn;
    private View powerCard;
    private TextView errorBanner;

    private TextView rxRateView, rxTotalView;
    private TextView txRateView, txTotalView;
    private TextView pingValView, poolSubView;
    private TextView modeVpnBtn, modeProxyBtn;
    private TextView listenInfoView;
    private LinearLayout nodeListBox;
    private TextView nodeCountLabel;
    private TextView logView;
    private boolean logsExpanded = false;
    private long lastPingMs = 0;

    private final Runnable pollTask = new Runnable() {
        @Override
        public void run() {
            refreshState();
            ui.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new NodeStore(this);
        setContentView(buildRootView());
        handleIncomingIntent(getIntent());
        maybeAskNotificationPermission();
        renderNodes();
        updateHeaderCard();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIncomingIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        ui.removeCallbacks(pollTask);
        ui.post(pollTask);
    }

    @Override
    protected void onPause() {
        super.onPause();
        ui.removeCallbacks(pollTask);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        io.shutdownNow();
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data != null && "veil22".equals(data.getScheme())) {
            NodeStore.Node added = store.addUri(data.toString(), null);
            if (added != null) {
                toast("已導入節點：" + added.name);
                renderNodes();
                updateHeaderCard();
            }
        }
    }

    private void maybeAskNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            }
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable roundBg(int fill, int radiusDp, int strokeColor, int strokePx) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fill);
        gd.setCornerRadius(dp(radiusDp));
        if (strokePx > 0) gd.setStroke(strokePx, strokeColor);
        return gd;
    }

    private View buildRootView() {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(BG);
        sv.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(20), dp(18), dp(28));
        sv.addView(root);

        // 1. Header Bar
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        statusDot = new View(this);
        statusDot.setBackground(roundBg(MUTED, 5, 0, 0));
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(10), dp(10));
        dotLp.rightMargin = dp(10);
        header.addView(statusDot, dotLp);

        TextView brand = new TextView(this);
        brand.setText("Veil22");
        brand.setTextColor(TEXT);
        brand.setTextSize(21);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(brand);

        TextView ver = new TextView(this);
        ver.setText("v1.1");
        ver.setTextColor(MUTED);
        ver.setTextSize(11);
        ver.setTypeface(Typeface.MONOSPACE);
        ver.setPadding(dp(6), dp(2), dp(6), dp(2));
        ver.setBackground(roundBg(Color.parseColor("#14FFFFFF"), 5, 0, 0));
        LinearLayout.LayoutParams verLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        verLp.leftMargin = dp(8);
        header.addView(ver, verLp);

        View spacer = new View(this);
        header.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));

        statusLabel = new TextView(this);
        statusLabel.setText("未連線");
        statusLabel.setTextColor(MUTED);
        statusLabel.setTextSize(12);
        statusLabel.setTypeface(Typeface.MONOSPACE);
        header.addView(statusLabel);

        root.addView(header);
        addGap(root, 16);

        // 2. Hero Power Card
        LinearLayout pc = new LinearLayout(this);
        pc.setOrientation(LinearLayout.HORIZONTAL);
        pc.setGravity(Gravity.CENTER_VERTICAL);
        pc.setPadding(dp(16), dp(16), dp(16), dp(16));
        pc.setBackground(roundBg(CARD, 16, BORDER, dp(1)));
        powerCard = pc;

        LinearLayout infoCol = new LinearLayout(this);
        infoCol.setOrientation(LinearLayout.VERTICAL);
        nodeTitleView = new TextView(this);
        nodeTitleView.setTextColor(TEXT);
        nodeTitleView.setTextSize(17);
        nodeTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        nodeTitleView.setSingleLine(true);
        nodeTitleView.setEllipsize(TextUtils.TruncateAt.END);
        infoCol.addView(nodeTitleView);

        nodeMetaView = new TextView(this);
        nodeMetaView.setTextColor(MINT);
        nodeMetaView.setTextSize(11);
        nodeMetaView.setTypeface(Typeface.MONOSPACE);
        nodeMetaView.setPadding(0, dp(4), 0, 0);
        infoCol.addView(nodeMetaView);

        nodeHostView = new TextView(this);
        nodeHostView.setTextColor(MUTED);
        nodeHostView.setTextSize(11.5f);
        nodeHostView.setTypeface(Typeface.MONOSPACE);
        nodeHostView.setSingleLine(true);
        nodeHostView.setEllipsize(TextUtils.TruncateAt.END);
        nodeHostView.setPadding(0, dp(3), 0, 0);
        infoCol.addView(nodeHostView);

        pc.addView(infoCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        powerBtn = new TextView(this);
        powerBtn.setText("⏻");
        powerBtn.setTextSize(26);
        powerBtn.setTextColor(TEXT);
        powerBtn.setGravity(Gravity.CENTER);
        powerBtn.setBackground(roundBg(CARD_HI, 32, BORDER, dp(1)));
        powerBtn.setOnClickListener(v -> toggleConnection());
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(dp(64), dp(64));
        pLp.leftMargin = dp(12);
        pc.addView(powerBtn, pLp);

        root.addView(pc);

        errorBanner = new TextView(this);
        errorBanner.setTextColor(ROSE);
        errorBanner.setTextSize(12);
        errorBanner.setPadding(dp(12), dp(8), dp(12), dp(8));
        errorBanner.setBackground(roundBg(Color.parseColor("#24F05C61"), 10, 0, 0));
        errorBanner.setVisibility(View.GONE);
        LinearLayout.LayoutParams ebLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ebLp.topMargin = dp(8);
        root.addView(errorBanner, ebLp);

        addGap(root, 12);

        // 3. Mode Switcher (Global VPN vs Ultra-Fast Local Proxy for Bettbox/Clash)
        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setBackground(roundBg(CARD, 12, BORDER, dp(1)));
        modeRow.setPadding(dp(4), dp(4), dp(4), dp(4));

        modeVpnBtn = makeSegmentButton("全局 VPN (TUN)", true);
        modeProxyBtn = makeSegmentButton("本地代理 (Bettbox/Clash)", false);
        modeVpnBtn.setOnClickListener(v -> {
            store.setVpnMode(true);
            styleModeButtons();
            if (VeilVpnService.running && !VeilVpnService.activeVpnMode) {
                toast("已切換為全局 VPN，重連後生效");
            }
        });
        modeProxyBtn.setOnClickListener(v -> {
            store.setVpnMode(false);
            styleModeButtons();
            if (VeilVpnService.running && VeilVpnService.activeVpnMode) {
                toast("已切換為本地代理，重連後生效");
            }
        });
        modeRow.addView(modeVpnBtn, new LinearLayout.LayoutParams(0, dp(38), 1f));
        modeRow.addView(modeProxyBtn, new LinearLayout.LayoutParams(0, dp(38), 1f));
        root.addView(modeRow);
        styleModeButtons();

        addGap(root, 12);

        // 4. Telemetry Strip (Down / Up / Ping)
        LinearLayout statsRow = new LinearLayout(this);
        rxRateView = new TextView(this); rxTotalView = new TextView(this);
        txRateView = new TextView(this); txTotalView = new TextView(this);
        pingValView = new TextView(this); poolSubView = new TextView(this);

        View rxTile = makeMetricTile("下載 ↓", MINT, rxRateView, rxTotalView);
        View txTile = makeMetricTile("上載 ↑", BLUE, txRateView, txTotalView);
        View pingTile = makeMetricTile("延遲 ⚡", AMBER, pingValView, poolSubView);
        pingValView.setText("測速");
        poolSubView.setText("點擊探測");
        pingTile.setOnClickListener(v -> triggerPing());

        LinearLayout.LayoutParams t1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        t1.rightMargin = dp(8);
        LinearLayout.LayoutParams t2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        t2.rightMargin = dp(8);
        LinearLayout.LayoutParams t3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        statsRow.addView(rxTile, t1);
        statsRow.addView(txTile, t2);
        statsRow.addView(pingTile, t3);
        root.addView(statsRow);

        addGap(root, 8);
        listenInfoView = new TextView(this);
        listenInfoView.setTextColor(MUTED);
        listenInfoView.setTextSize(11);
        listenInfoView.setTypeface(Typeface.MONOSPACE);
        listenInfoView.setOnClickListener(v -> {
            String ep = "socks5://127.0.0.1:" + store.getListenPort();
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("veil22", ep));
            toast("已複製 " + ep);
        });
        root.addView(listenInfoView);

        addGap(root, 18);

        // 5. Nodes Section
        LinearLayout nodeHdr = new LinearLayout(this);
        nodeHdr.setGravity(Gravity.CENTER_VERTICAL);
        nodeCountLabel = new TextView(this);
        nodeCountLabel.setTextColor(MUTED);
        nodeCountLabel.setTextSize(12.5f);
        nodeCountLabel.setTypeface(Typeface.DEFAULT_BOLD);
        nodeHdr.addView(nodeCountLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView pasteBtn = makeActionChip("貼上導入", MINT);
        pasteBtn.setOnClickListener(v -> pasteClipboardUri());
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pbLp.rightMargin = dp(8);
        nodeHdr.addView(pasteBtn, pbLp);

        TextView addBtn = makeActionChip("+ 新增", TEXT);
        addBtn.setOnClickListener(v -> showImportDialog(""));
        nodeHdr.addView(addBtn);
        root.addView(nodeHdr);

        addGap(root, 8);
        nodeListBox = new LinearLayout(this);
        nodeListBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(nodeListBox);

        addGap(root, 18);

        // 6. Speed Tuning Card
        TextView tuneTitle = new TextView(this);
        tuneTitle.setText("速度與連線參數");
        tuneTitle.setTextColor(MUTED);
        tuneTitle.setTextSize(12.5f);
        tuneTitle.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(tuneTitle);
        addGap(root, 8);

        LinearLayout tuneCard = new LinearLayout(this);
        tuneCard.setOrientation(LinearLayout.VERTICAL);
        tuneCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        tuneCard.setBackground(roundBg(CARD, 14, BORDER, dp(1)));

        tuneCard.addView(makeChoiceRow("並發外層連線", new int[]{1, 2, 4, 8}, "", store.getPoolConns(), v -> {
            store.setPoolConns(v);
            toast("已設為 " + v + " 條並發連線（重連生效）");
        }));
        addDivider(tuneCard);
        tuneCard.addView(makeChoiceRow("單流窗口 (BDP)", new int[]{4, 8, 16}, "M", store.getStreamWinMB(), v -> {
            store.setStreamWinMB(v);
            toast("已設為 " + v + " MiB 窗口（重連生效）");
        }));
        addDivider(tuneCard);

        LinearLayout portRow = new LinearLayout(this);
        portRow.setGravity(Gravity.CENTER_VERTICAL);
        portRow.setPadding(0, dp(6), 0, dp(6));
        TextView portLbl = new TextView(this);
        portLbl.setText("本地代理埠 (SOCKS5/HTTP)");
        portLbl.setTextColor(TEXT);
        portLbl.setTextSize(13);
        portRow.addView(portLbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView portVal = makeActionChip(String.valueOf(store.getListenPort()), MINT);
        portVal.setTypeface(Typeface.MONOSPACE);
        portVal.setOnClickListener(v -> showPortDialog(portVal));
        portRow.addView(portVal);
        tuneCard.addView(portRow);
        addDivider(tuneCard);

        LinearLayout lanRow = new LinearLayout(this);
        lanRow.setGravity(Gravity.CENTER_VERTICAL);
        lanRow.setPadding(0, dp(4), 0, dp(2));
        TextView lanLbl = new TextView(this);
        lanLbl.setText("允許區域網連線 (LAN)");
        lanLbl.setTextColor(TEXT);
        lanLbl.setTextSize(13);
        lanRow.addView(lanLbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch lanSw = new Switch(this);
        lanSw.setChecked(store.isAllowLan());
        lanSw.setOnCheckedChangeListener((btn, checked) -> {
            store.setAllowLan(checked);
            updateListenLabel();
        });
        lanRow.addView(lanSw);
        tuneCard.addView(lanRow);
        root.addView(tuneCard);

        addGap(root, 16);

        // 7. Collapsible Logs
        TextView logToggle = new TextView(this);
        logToggle.setText("▸ 執行日誌");
        logToggle.setTextColor(MUTED);
        logToggle.setTextSize(12.5f);
        logToggle.setTypeface(Typeface.DEFAULT_BOLD);
        logToggle.setPadding(0, dp(4), 0, dp(6));
        root.addView(logToggle);

        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#B0BAC9"));
        logView.setTextSize(10.5f);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setPadding(dp(12), dp(10), dp(12), dp(10));
        logView.setBackground(roundBg(Color.parseColor("#0B0D11"), 10, BORDER, dp(1)));
        logView.setVisibility(View.GONE);
        root.addView(logView);

        logToggle.setOnClickListener(v -> {
            logsExpanded = !logsExpanded;
            logToggle.setText(logsExpanded ? "▾ 執行日誌" : "▸ 執行日誌");
            logView.setVisibility(logsExpanded ? View.VISIBLE : View.GONE);
            refreshLogsText(null);
        });

        updateListenLabel();
        return sv;
    }

    private TextView makeSegmentButton(String text, boolean left) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(12.5f);
        tv.setGravity(Gravity.CENTER);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private void styleModeButtons() {
        boolean vpn = store.isVpnMode();
        modeVpnBtn.setBackground(vpn ? roundBg(MINT, 9, 0, 0) : null);
        modeVpnBtn.setTextColor(vpn ? Color.parseColor("#0B110E") : MUTED);
        modeProxyBtn.setBackground(!vpn ? roundBg(MINT, 9, 0, 0) : null);
        modeProxyBtn.setTextColor(!vpn ? Color.parseColor("#0B110E") : MUTED);
    }

    private View makeMetricTile(String title, int tint, TextView valTv, TextView subTv) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(11), dp(10), dp(11), dp(10));
        box.setBackground(roundBg(CARD, 12, BORDER, dp(1)));

        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(tint);
        t.setTextSize(11);
        box.addView(t);

        valTv.setText("0 B/s");
        valTv.setTextColor(TEXT);
        valTv.setTextSize(13.5f);
        valTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        valTv.setSingleLine(true);
        valTv.setPadding(0, dp(3), 0, dp(2));
        box.addView(valTv);

        subTv.setText("0 B");
        subTv.setTextColor(MUTED);
        subTv.setTextSize(10.5f);
        subTv.setTypeface(Typeface.MONOSPACE);
        subTv.setSingleLine(true);
        box.addView(subTv);
        return box;
    }

    private TextView makeActionChip(String label, int textColor) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(textColor);
        tv.setTextSize(12);
        tv.setPadding(dp(10), dp(5), dp(10), dp(5));
        tv.setBackground(roundBg(CARD_HI, 8, BORDER, dp(1)));
        return tv;
    }

    private interface IntConsumer { void accept(int v); }

    private View makeChoiceRow(String label, int[] options, String suffix, int current, IntConsumer onPick) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(6));

        TextView lbl = new TextView(this);
        lbl.setText(label);
        lbl.setTextColor(TEXT);
        lbl.setTextSize(13);
        row.addView(lbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        LinearLayout group = new LinearLayout(this);
        TextView[] btns = new TextView[options.length];
        for (int i = 0; i < options.length; i++) {
            final int val = options[i];
            TextView b = new TextView(this);
            b.setText(val + suffix);
            b.setTextSize(11.5f);
            b.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            b.setGravity(Gravity.CENTER);
            b.setPadding(dp(10), dp(5), dp(10), dp(5));
            boolean sel = (val == current);
            b.setBackground(roundBg(sel ? MINT : CARD_HI, 7, 0, 0));
            b.setTextColor(sel ? Color.parseColor("#0B110E") : MUTED);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0) lp.leftMargin = dp(5);
            group.addView(b, lp);
            btns[i] = b;
            b.setOnClickListener(v -> {
                for (int j = 0; j < btns.length; j++) {
                    boolean active = (options[j] == val);
                    btns[j].setBackground(roundBg(active ? MINT : CARD_HI, 7, 0, 0));
                    btns[j].setTextColor(active ? Color.parseColor("#0B110E") : MUTED);
                }
                onPick.accept(val);
            });
        }
        row.addView(group);
        return row;
    }

    private void addGap(LinearLayout parent, int hDp) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(hDp)));
    }

    private void addDivider(LinearLayout parent) {
        View d = new View(this);
        d.setBackgroundColor(Color.parseColor("#14FFFFFF"));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1);
        lp.topMargin = dp(4);
        lp.bottomMargin = dp(4);
        parent.addView(d, lp);
    }

    private void updateListenLabel() {
        String host = store.isAllowLan() ? "0.0.0.0" : "127.0.0.1";
        listenInfoView.setText("SOCKS5 / HTTP 入口：" + host + ":" + store.getListenPort() + "（點擊複製）");
    }

    private void updateHeaderCard() {
        NodeStore.Node sel = store.getSelectedNode();
        if (sel == null) {
            nodeTitleView.setText("尚未匯入節點");
            nodeMetaView.setText("支援 PHANTOM-TLS · 後量子 PQ");
            nodeHostView.setText("點擊下方「貼上導入」加入 veil22:// 連結");
        } else {
            nodeTitleView.setText(sel.name);
            String m = "direct-aead".equals(sel.mode) ? "DIRECT-AEAD" : "PHANTOM-TLS";
            nodeMetaView.setText(m + " · " + sel.cipher.toUpperCase(Locale.US) + (sel.pq ? " · PQ" : ""));
            nodeHostView.setText(sel.sni.isEmpty() ? sel.server : sel.server + "  [" + sel.sni + "]");
        }
    }

    private void renderNodes() {
        nodeListBox.removeAllViews();
        List<NodeStore.Node> nodes = store.getNodes();
        NodeStore.Node sel = store.getSelectedNode();
        nodeCountLabel.setText("節點（" + nodes.size() + "）");

        if (nodes.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("仲未有節點。喺 VPS 跑 veil22 keygen 複製 veil22:// 連結再貼上就得。");
            empty.setTextColor(MUTED);
            empty.setTextSize(12);
            empty.setPadding(dp(14), dp(14), dp(14), dp(14));
            empty.setBackground(roundBg(CARD, 12, BORDER, dp(1)));
            nodeListBox.addView(empty);
            return;
        }

        for (int i = 0; i < nodes.size(); i++) {
            final NodeStore.Node n = nodes.get(i);
            boolean active = sel != null && sel.id.equals(n.id);

            LinearLayout row = new LinearLayout(this);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(14), dp(11), dp(12), dp(11));
            row.setBackground(roundBg(active ? CARD_HI : CARD, 12, active ? Color.parseColor("#6629D18F") : BORDER, dp(1)));

            View indicator = new View(this);
            indicator.setBackground(roundBg(active ? MINT : Color.parseColor("#38FFFFFF"), 5, 0, 0));
            LinearLayout.LayoutParams iLp = new LinearLayout.LayoutParams(dp(9), dp(9));
            iLp.rightMargin = dp(12);
            row.addView(indicator, iLp);

            LinearLayout col = new LinearLayout(this);
            col.setOrientation(LinearLayout.VERTICAL);
            TextView t = new TextView(this);
            t.setText(n.name);
            t.setTextColor(TEXT);
            t.setTextSize(14);
            t.setTypeface(active ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
            t.setSingleLine(true);
            col.addView(t);

            TextView sub = new TextView(this);
            sub.setText(n.server + (n.sni.isEmpty() ? "" : " · " + n.sni));
            sub.setTextColor(MUTED);
            sub.setTextSize(11);
            sub.setTypeface(Typeface.MONOSPACE);
            sub.setSingleLine(true);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            col.addView(sub);
            row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView del = new TextView(this);
            del.setText("✕");
            del.setTextColor(MUTED);
            del.setTextSize(14);
            del.setPadding(dp(10), dp(4), dp(6), dp(4));
            del.setOnClickListener(v -> {
                boolean wasRunning = VeilVpnService.running && active;
                store.deleteNode(n.id);
                if (wasRunning) stopTunnel();
                renderNodes();
                updateHeaderCard();
            });
            row.addView(del);

            row.setOnClickListener(v -> {
                store.setSelectedId(n.id);
                renderNodes();
                updateHeaderCard();
                if (VeilVpnService.running) {
                    stopTunnel();
                    ui.postDelayed(this::startTunnel, 300);
                }
            });

            LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0) rLp.topMargin = dp(7);
            nodeListBox.addView(row, rLp);
        }
    }

    private void pasteClipboardUri() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
            CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            if (cs != null && cs.toString().contains("veil22://")) {
                NodeStore.Node added = store.addUri(cs.toString(), null);
                if (added != null) {
                    toast("已導入：" + added.name);
                    renderNodes();
                    updateHeaderCard();
                    return;
                }
            }
        }
        toast("剪貼簿冇 veil22:// 連結，請手動貼上");
        showImportDialog("");
    }

    private void showImportDialog(String initialUri) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(18), dp(12), dp(18), dp(4));

        EditText nameEt = new EditText(this);
        nameEt.setHint("備註名稱（可留空）");
        nameEt.setSingleLine(true);
        box.addView(nameEt);

        EditText uriEt = new EditText(this);
        uriEt.setHint("veil22://...");
        uriEt.setText(initialUri);
        uriEt.setTypeface(Typeface.MONOSPACE);
        uriEt.setTextSize(12);
        box.addView(uriEt);

        new AlertDialog.Builder(this)
                .setTitle("新增 Veil22 節點")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("儲存", (d, w) -> {
                    NodeStore.Node n = store.addUri(uriEt.getText().toString(), nameEt.getText().toString());
                    if (n == null) {
                        toast("連結格式無效（需以 veil22:// 開頭）");
                    } else {
                        toast("已新增：" + n.name);
                        renderNodes();
                        updateHeaderCard();
                    }
                })
                .show();
    }

    private void showPortDialog(TextView labelToUpdate) {
        EditText et = new EditText(this);
        et.setInputType(InputType.TYPE_CLASS_NUMBER);
        et.setText(String.valueOf(store.getListenPort()));
        et.setPadding(dp(18), dp(12), dp(18), dp(12));
        new AlertDialog.Builder(this)
                .setTitle("設定本地代理埠 (1024-65535)")
                .setView(et)
                .setNegativeButton("取消", null)
                .setPositiveButton("確定", (d, w) -> {
                    try {
                        int p = Integer.parseInt(et.getText().toString().trim());
                        if (p >= 1024 && p <= 65535) {
                            store.setListenPort(p);
                            labelToUpdate.setText(String.valueOf(p));
                            updateListenLabel();
                            toast("已更新埠號為 " + p + "（重連生效）");
                        }
                    } catch (Exception ignored) {
                    }
                })
                .show();
    }

    private void toggleConnection() {
        if (VeilVpnService.running) {
            stopTunnel();
        } else {
            startTunnel();
        }
    }

    private void startTunnel() {
        if (store.getSelectedNode() == null) {
            toast("請先匯入一個 veil22:// 節點");
            return;
        }
        lastPingMs = 0;
        if (store.isVpnMode()) {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                startActivityForResult(prep, REQ_VPN);
                return;
            }
        }
        launchService(store.isVpnMode());
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                launchService(true);
            } else {
                toast("未授予 VPN 權限；可改用「本地代理」模式");
            }
        }
    }

    private void launchService(boolean vpnMode) {
        Intent i = new Intent(this, VeilVpnService.class)
                .setAction(VeilVpnService.ACTION_START)
                .putExtra(VeilVpnService.EXTRA_VPN_MODE, vpnMode);
        startForegroundService(i);
        ui.postDelayed(this::refreshState, 250);
    }

    private void stopTunnel() {
        Intent i = new Intent(this, VeilVpnService.class).setAction(VeilVpnService.ACTION_STOP);
        startService(i);
        ui.postDelayed(this::refreshState, 180);
    }

    private void refreshState() {
        boolean on = VeilVpnService.running;
        String err = VeilVpnService.lastError;
        if (err != null && !err.isEmpty() && !on) {
            errorBanner.setText(err);
            errorBanner.setVisibility(View.VISIBLE);
        } else {
            errorBanner.setVisibility(View.GONE);
        }

        if (!on) {
            statusDot.setBackground(roundBg(err != null && !err.isEmpty() ? ROSE : MUTED, 5, 0, 0));
            statusLabel.setText(err != null && !err.isEmpty() ? "異常" : "未連線");
            statusLabel.setTextColor(err != null && !err.isEmpty() ? ROSE : MUTED);
            powerBtn.setBackground(roundBg(CARD_HI, 32, BORDER, dp(1)));
            powerBtn.setTextColor(TEXT);
            powerCard.setBackground(roundBg(CARD, 16, BORDER, dp(1)));
            rxRateView.setText("0 B/s"); rxTotalView.setText("0 B");
            txRateView.setText("0 B/s"); txTotalView.setText("0 B");
            pingValView.setText("測速"); poolSubView.setText("點擊探測");
            if (logsExpanded) refreshLogsText(null);
            return;
        }

        statusDot.setBackground(roundBg(MINT, 5, 0, 0));
        powerBtn.setBackground(roundBg(MINT, 32, 0, 0));
        powerBtn.setTextColor(Color.parseColor("#0B110E"));
        powerCard.setBackground(roundBg(CARD, 16, Color.parseColor("#6629D18F"), dp(1)));

        final int port = VeilVpnService.statsPort;
        final String token = VeilVpnService.statsToken;
        if (port <= 0) return;

        io.execute(() -> {
            try {
                URL url = new URL("http://127.0.0.1:" + port + "/status" + (logsExpanded ? "?logs=1" : ""));
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(900);
                conn.setReadTimeout(900);
                conn.setRequestProperty("Authorization", "Bearer " + token);
                if (conn.getResponseCode() == 200) {
                    String body = readAll(conn);
                    JSONObject o = new JSONObject(body);
                    long upSec = o.optLong("uptime_sec", 0);
                    double rxRate = o.optDouble("rx_rate_bps", 0);
                    double txRate = o.optDouble("tx_rate_bps", 0);
                    long rxBytes = o.optLong("rx_bytes", 0);
                    long txBytes = o.optLong("tx_bytes", 0);
                    int sessions = o.optInt("sessions", 0);
                    int streams = o.optInt("active_streams", 0);
                    long ping = o.optLong("ping_ms", 0);
                    if (ping > 0) lastPingMs = ping;
                    JSONArray lArr = o.optJSONArray("logs");

                    ui.post(() -> {
                        if (!VeilVpnService.running) return;
                        String tag = VeilVpnService.activeVpnMode ? "VPN" : "代理";
                        statusLabel.setText(tag + " · " + formatUptime(upSec));
                        statusLabel.setTextColor(MINT);
                        rxRateView.setText(formatRate(rxRate));
                        rxTotalView.setText(formatBytes(rxBytes));
                        txRateView.setText(formatRate(txRate));
                        txTotalView.setText(formatBytes(txBytes));
                        pingValView.setText(lastPingMs > 0 ? (lastPingMs + " ms") : "測速");
                        poolSubView.setText(sessions + " 池 · " + streams + " 流");
                        if (logsExpanded) refreshLogsText(lArr);
                    });
                }
                conn.disconnect();
            } catch (Exception ignored) {
            }
        });
    }

    private void triggerPing() {
        if (!VeilVpnService.running || VeilVpnService.statsPort <= 0) {
            toast("請先連線再測速");
            return;
        }
        pingValView.setText("...");
        final int port = VeilVpnService.statsPort;
        final String token = VeilVpnService.statsToken;
        io.execute(() -> {
            try {
                URL url = new URL("http://127.0.0.1:" + port + "/ping");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(6000);
                conn.setRequestProperty("Authorization", "Bearer " + token);
                String body = readAll(conn);
                JSONObject o = new JSONObject(body);
                boolean ok = o.optBoolean("ok", false);
                long ms = o.optLong("ping_ms", 0);
                String err = o.optString("error", "逾時");
                conn.disconnect();
                ui.post(() -> {
                    if (ok) {
                        lastPingMs = ms;
                        pingValView.setText(ms + " ms");
                        toast("隧道延遲：" + ms + " ms");
                    } else {
                        pingValView.setText("失敗");
                        toast("測速失敗：" + err);
                    }
                });
            } catch (Exception e) {
                ui.post(() -> {
                    pingValView.setText("逾時");
                    toast("測速逾時");
                });
            }
        });
    }

    private void refreshLogsText(JSONArray apiLogs) {
        StringBuilder sb = new StringBuilder();
        if (apiLogs != null && apiLogs.length() > 0) {
            int start = Math.max(0, apiLogs.length() - 30);
            for (int i = start; i < apiLogs.length(); i++) {
                sb.append(apiLogs.optString(i)).append('\n');
            }
        } else {
            List<String> buf = VeilVpnService.logBuffer;
            int start = Math.max(0, buf.size() - 30);
            for (int i = start; i < buf.size(); i++) {
                sb.append(buf.get(i)).append('\n');
            }
        }
        logView.setText(sb.length() == 0 ? "（暫無日誌）" : sb.toString().trim());
    }

    private static String readAll(HttpURLConnection c) throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(
                c.getResponseCode() >= 400 ? c.getErrorStream() : c.getInputStream()));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line);
        br.close();
        return sb.toString();
    }

    private static String formatBytes(long b) {
        double d = Math.max(0, b);
        if (d < 1024) return b + " B";
        if (d < 1024 * 1024) return String.format(Locale.US, "%.1f KB", d / 1024);
        if (d < 1024L * 1024 * 1024) return String.format(Locale.US, "%.2f MB", d / (1024 * 1024));
        return String.format(Locale.US, "%.2f GB", d / (1024.0 * 1024 * 1024));
    }

    private static String formatRate(double bps) {
        if (bps < 1024) return String.format(Locale.US, "%.0f B/s", Math.max(0, bps));
        if (bps < 1024 * 1024) return String.format(Locale.US, "%.1f KB/s", bps / 1024);
        return String.format(Locale.US, "%.2f MB/s", bps / (1024 * 1024));
    }

    private static String formatUptime(long s) {
        s = Math.max(0, s);
        long h = s / 3600, m = (s % 3600) / 60, r = s % 60;
        if (h > 0) return String.format(Locale.US, "%d:%02d:%02d", h, m, r);
        return String.format(Locale.US, "%02d:%02d", m, r);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
