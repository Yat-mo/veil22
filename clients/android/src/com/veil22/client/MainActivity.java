package com.veil22.client;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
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
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.EditText;
import android.widget.ImageView;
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

import static com.veil22.client.VeilWidgets.*;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;
    private static final int REQ_NOTIF = 1002;

    private NodeStore store;
    private Palette pal;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private View statusDot;
    private TextView statusTopText;
    private PowerButtonView powerBtn;
    private TextView heroStateView;
    private TextView heroNodeView;
    private TextView errorBanner;

    private TextView modeVpnBtn, modeProxyBtn;
    private LinearLayout statsBar;
    private TextView rxText, txText, pingBtn;

    private LinearLayout nodeCard;
    private TextView nodeHeaderLabel;

    private long lastPingMs = 0;
    private long optimisticStartUntil = 0;
    private JSONArray latestApiLogs = null;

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
        pal = Palette.of(this);
        configureEdgeToEdge();
        store = new NodeStore(this);
        setContentView(buildRootView());
        handleIncomingIntent(getIntent());
        maybeAskNotificationPermission();
        renderNodes();
        updateHeroNode();
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdge() {
        Window w = getWindow();
        w.setStatusBarColor(Color.TRANSPARENT);
        w.setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            w.setDecorFitsSystemWindows(false);
            WindowInsetsController ctrl = w.getInsetsController();
            if (ctrl != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                ctrl.setSystemBarsAppearance(pal.dark ? 0 : mask, mask);
            }
        } else {
            int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
            if (!pal.dark) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                    flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                }
            }
            w.getDecorView().setSystemUiVisibility(flags);
        }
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
                toast("已導入：" + added.name);
                renderNodes();
                updateHeroNode();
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

    private float dens() { return getResources().getDisplayMetrics().density; }
    private int dp(int v) { return Math.round(v * dens()); }
    private float dpf(float v) { return v * dens(); }

    private GradientDrawable roundBg(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fill);
        gd.setCornerRadius(dpf(radiusDp));
        if (strokeDp > 0) gd.setStroke(Math.max(1, Math.round(strokeDp * dens())), strokeColor);
        return gd;
    }

    private Drawable rippleBg(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable content = roundBg(fill, radiusDp, strokeColor, strokeDp);
        GradientDrawable mask = roundBg(Color.WHITE, radiusDp, 0, 0);
        return new RippleDrawable(ColorStateList.valueOf(pal.ripple), content, mask);
    }

    private int dialogTheme() {
        return pal.dark
                ? android.R.style.Theme_Material_Dialog_Alert
                : android.R.style.Theme_Material_Light_Dialog_Alert;
    }

    private View buildRootView() {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(pal.bg);
        sv.setFillViewport(true);
        sv.setVerticalScrollBarEnabled(false);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        final int padH = dp(20);
        final int padTop = dp(14);
        final int padBot = dp(28);
        root.setPadding(padH, padTop, padH, padBot);
        sv.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        sv.setOnApplyWindowInsetsListener((v, insets) -> {
            int top, bot, left, right;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                top = sys.top; bot = sys.bottom; left = sys.left; right = sys.right;
            } else {
                top = legacyTop(insets); bot = legacyBot(insets);
                left = legacyLeft(insets); right = legacyRight(insets);
            }
            root.setPadding(padH + left, padTop + top, padH + right, padBot + bot);
            return insets;
        });

        // 1. Minimal Header (User's round emblem + Veil22 + uptime + quiet settings button)
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);

        ImageView avatar = new ImageView(this);
        avatar.setImageResource(R.drawable.veil_emblem);
        avatar.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams avLp = new LinearLayout.LayoutParams(dp(28), dp(28));
        avLp.rightMargin = dp(10);
        header.addView(avatar, avLp);

        TextView brand = new TextView(this);
        brand.setText("Veil22");
        brand.setTextColor(pal.fg);
        brand.setTextSize(18.5f);
        brand.setLetterSpacing(-0.02f);
        brand.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        header.addView(brand);

        header.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));

        statusDot = new View(this);
        statusDot.setBackground(roundBg(pal.fgMuted, 3, 0, 0));
        LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(dp(6), dp(6));
        dLp.rightMargin = dp(6);
        header.addView(statusDot, dLp);

        statusTopText = new TextView(this);
        statusTopText.setText("未連線");
        statusTopText.setTextColor(pal.fgMuted);
        statusTopText.setTextSize(12);
        statusTopText.setFontFeatureSettings("tnum");
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stLp.rightMargin = dp(12);
        header.addView(statusTopText, stLp);

        TextView settingsBtn = new TextView(this);
        settingsBtn.setText("⚙");
        settingsBtn.setTextColor(pal.fgMuted);
        settingsBtn.setTextSize(17);
        settingsBtn.setGravity(Gravity.CENTER);
        settingsBtn.setContentDescription("設定");
        settingsBtn.setBackground(rippleBg(pal.muted, 10, 0, 0));
        settingsBtn.setOnClickListener(v -> showSettingsDialog());
        header.addView(settingsBtn, new LinearLayout.LayoutParams(dp(34), dp(34)));

        root.addView(header);
        addGap(root, 40);

        // 2. Calm Centered Power Stage
        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);

        powerBtn = new PowerButtonView(this, pal);
        powerBtn.setOnClickListener(v -> toggleConnection());
        hero.addView(powerBtn, new LinearLayout.LayoutParams(dp(156), dp(156)));

        addGap(hero, 4);

        heroStateView = new TextView(this);
        heroStateView.setText("點擊連線");
        heroStateView.setTextColor(pal.fg);
        heroStateView.setTextSize(19);
        heroStateView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        heroStateView.setGravity(Gravity.CENTER);
        hero.addView(heroStateView);

        heroNodeView = new TextView(this);
        heroNodeView.setTextColor(pal.fgMuted);
        heroNodeView.setTextSize(13);
        heroNodeView.setSingleLine(true);
        heroNodeView.setEllipsize(TextUtils.TruncateAt.END);
        heroNodeView.setGravity(Gravity.CENTER);
        heroNodeView.setPadding(dp(20), dp(4), dp(20), 0);
        hero.addView(heroNodeView);

        errorBanner = new TextView(this);
        errorBanner.setTextColor(pal.danger);
        errorBanner.setTextSize(12);
        errorBanner.setGravity(Gravity.CENTER);
        errorBanner.setPadding(dp(14), dp(8), dp(14), dp(8));
        errorBanner.setBackground(roundBg(pal.dangerSoft, 10, 0, 0));
        errorBanner.setVisibility(View.GONE);
        LinearLayout.LayoutParams ebLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ebLp.topMargin = dp(12);
        hero.addView(errorBanner, ebLp);

        addGap(hero, 22);

        // Clean flat segmented control (Alma style)
        LinearLayout seg = new LinearLayout(this);
        seg.setBackground(roundBg(pal.muted, 11, 0, 0));
        seg.setPadding(dp(3), dp(3), dp(3), dp(3));

        modeVpnBtn = makeSegItem("全局 VPN");
        modeProxyBtn = makeSegItem("本地代理");
        modeVpnBtn.setOnClickListener(v -> {
            store.setVpnMode(true);
            styleSeg();
            if (VeilVpnService.running && !VeilVpnService.activeVpnMode) {
                toast("已切換為全局 VPN，重連後生效");
            }
        });
        modeProxyBtn.setOnClickListener(v -> {
            store.setVpnMode(false);
            styleSeg();
            if (VeilVpnService.running && VeilVpnService.activeVpnMode) {
                toast("已切換為本地代理，重連後生效");
            }
        });
        seg.addView(modeVpnBtn, new LinearLayout.LayoutParams(0, dp(36), 1f));
        seg.addView(modeProxyBtn, new LinearLayout.LayoutParams(0, dp(36), 1f));
        hero.addView(seg, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        styleSeg();

        root.addView(hero);
        addGap(root, 26);

        // 3. Quiet Single-Line Stats Strip (shown only when connected)
        statsBar = new LinearLayout(this);
        statsBar.setGravity(Gravity.CENTER_VERTICAL);
        statsBar.setPadding(dp(14), dp(11), dp(12), dp(11));
        statsBar.setBackground(roundBg(pal.card, 12, pal.border, 1f));
        statsBar.setVisibility(View.GONE);

        rxText = new TextView(this);
        rxText.setText("↓ 0 B/s");
        rxText.setTextColor(pal.fg);
        rxText.setTextSize(12.5f);
        rxText.setFontFeatureSettings("tnum");
        rxText.setTypeface(Typeface.MONOSPACE);
        rxText.setSingleLine(true);
        statsBar.addView(rxText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        txText = new TextView(this);
        txText.setText("↑ 0 B/s");
        txText.setTextColor(pal.fgMuted);
        txText.setTextSize(12.5f);
        txText.setFontFeatureSettings("tnum");
        txText.setTypeface(Typeface.MONOSPACE);
        txText.setSingleLine(true);
        statsBar.addView(txText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        pingBtn = new TextView(this);
        pingBtn.setText("測速");
        pingBtn.setTextColor(pal.primary);
        pingBtn.setTextSize(12);
        pingBtn.setFontFeatureSettings("tnum");
        pingBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pingBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        pingBtn.setBackground(rippleBg(pal.muted, 8, 0, 0));
        pingBtn.setOnClickListener(v -> triggerPing());
        statsBar.addView(pingBtn);

        LinearLayout.LayoutParams sbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sbLp.bottomMargin = dp(24);
        root.addView(statsBar, sbLp);

        // 4. Clean Grouped Node List
        LinearLayout nodeHdr = new LinearLayout(this);
        nodeHdr.setGravity(Gravity.CENTER_VERTICAL);
        nodeHdr.setPadding(dp(2), 0, dp(2), 0);

        nodeHeaderLabel = new TextView(this);
        nodeHeaderLabel.setText("節點");
        nodeHeaderLabel.setTextColor(pal.fgMuted);
        nodeHeaderLabel.setTextSize(12.5f);
        nodeHeaderLabel.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        nodeHdr.addView(nodeHeaderLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView pasteBtn = makeQuietTextBtn("貼上", pal.primary);
        pasteBtn.setOnClickListener(v -> pasteClipboardUri());
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pLp.rightMargin = dp(6);
        nodeHdr.addView(pasteBtn, pLp);

        TextView addBtn = makeQuietTextBtn("+ 新增", pal.fgSub);
        addBtn.setOnClickListener(v -> showImportDialog(""));
        nodeHdr.addView(addBtn);
        root.addView(nodeHdr);

        addGap(root, 8);

        nodeCard = new LinearLayout(this);
        nodeCard.setOrientation(LinearLayout.VERTICAL);
        nodeCard.setBackground(roundBg(pal.card, 14, pal.border, 1f));
        root.addView(nodeCard);

        return sv;
    }

    @SuppressWarnings("deprecation")
    private static int legacyTop(WindowInsets in) { return in.getSystemWindowInsetTop(); }
    @SuppressWarnings("deprecation")
    private static int legacyBot(WindowInsets in) { return in.getSystemWindowInsetBottom(); }
    @SuppressWarnings("deprecation")
    private static int legacyLeft(WindowInsets in) { return in.getSystemWindowInsetLeft(); }
    @SuppressWarnings("deprecation")
    private static int legacyRight(WindowInsets in) { return in.getSystemWindowInsetRight(); }

    private TextView makeSegItem(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(12.5f);
        tv.setGravity(Gravity.CENTER);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return tv;
    }

    private void styleSeg() {
        boolean vpn = store.isVpnMode();
        modeVpnBtn.setBackground(vpn ? roundBg(pal.card, 8.5f, pal.border, 0.75f) : null);
        modeVpnBtn.setTextColor(vpn ? pal.fg : pal.fgMuted);
        modeProxyBtn.setBackground(!vpn ? roundBg(pal.card, 8.5f, pal.border, 0.75f) : null);
        modeProxyBtn.setTextColor(!vpn ? pal.fg : pal.fgMuted);
    }

    private TextView makeQuietTextBtn(String label, int color) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(color);
        tv.setTextSize(12.5f);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        tv.setPadding(dp(10), dp(5), dp(10), dp(5));
        tv.setBackground(rippleBg(Color.TRANSPARENT, 8, 0, 0));
        return tv;
    }

    private void addGap(LinearLayout parent, int hDp) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(hDp)));
    }

    private void addHairline(LinearLayout parent, int leftMarginDp) {
        View d = new View(this);
        d.setBackgroundColor(pal.border);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1);
        lp.leftMargin = dp(leftMarginDp);
        parent.addView(d, lp);
    }

    private void updateHeroNode() {
        NodeStore.Node sel = store.getSelectedNode();
        if (sel == null) {
            heroNodeView.setText("尚未匯入節點");
        } else {
            heroNodeView.setText(sel.name + "  ·  " + sel.server);
        }
    }

    private void renderNodes() {
        nodeCard.removeAllViews();
        List<NodeStore.Node> nodes = store.getNodes();
        NodeStore.Node sel = store.getSelectedNode();
        nodeHeaderLabel.setText(nodes.isEmpty() ? "節點" : "節點 (" + nodes.size() + ")");

        if (nodes.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("貼上 veil22:// 連結即可開始");
            empty.setTextColor(pal.fgMuted);
            empty.setTextSize(13);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(16), dp(22), dp(16), dp(22));
            nodeCard.addView(empty);
            return;
        }

        for (int i = 0; i < nodes.size(); i++) {
            if (i > 0) addHairline(nodeCard, 40);
            final NodeStore.Node n = nodes.get(i);
            boolean active = sel != null && sel.id.equals(n.id);

            LinearLayout row = new LinearLayout(this);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(14), dp(12), dp(8), dp(12));
            row.setBackground(rippleBg(Color.TRANSPARENT, i == 0 || i == nodes.size() - 1 ? 14 : 0, 0, 0));

            View dot = new View(this);
            dot.setBackground(active
                    ? roundBg(pal.primary, 5, 0, 0)
                    : roundBg(Color.TRANSPARENT, 5, pal.border, 1.5f));
            LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(dp(10), dp(10));
            dLp.rightMargin = dp(14);
            row.addView(dot, dLp);

            LinearLayout col = new LinearLayout(this);
            col.setOrientation(LinearLayout.VERTICAL);

            TextView t = new TextView(this);
            t.setText(n.name);
            t.setTextColor(active ? pal.fg : pal.fgSub);
            t.setTextSize(14);
            t.setTypeface(Typeface.create("sans-serif-medium", active ? Typeface.BOLD : Typeface.NORMAL));
            t.setSingleLine(true);
            t.setEllipsize(TextUtils.TruncateAt.END);
            col.addView(t);

            TextView sub = new TextView(this);
            sub.setText(n.sni.isEmpty() ? n.server : n.server + " · " + n.sni);
            sub.setTextColor(pal.fgMuted);
            sub.setTextSize(11);
            sub.setTypeface(Typeface.MONOSPACE);
            sub.setSingleLine(true);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            sub.setPadding(0, dp(2), 0, 0);
            col.addView(sub);
            row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView del = new TextView(this);
            del.setText("×");
            del.setTextColor(pal.fgMuted);
            del.setTextSize(17);
            del.setGravity(Gravity.CENTER);
            del.setContentDescription("刪除 " + n.name);
            del.setBackground(rippleBg(Color.TRANSPARENT, 99, 0, 0));
            del.setOnClickListener(v -> confirmDeleteNode(n, active));
            row.addView(del, new LinearLayout.LayoutParams(dp(36), dp(36)));

            row.setOnClickListener(v -> {
                if (active) return;
                store.setSelectedId(n.id);
                renderNodes();
                updateHeroNode();
                if (VeilVpnService.running) {
                    stopTunnel();
                    ui.postDelayed(this::startTunnel, 280);
                }
            });

            nodeCard.addView(row);
        }
    }

    // MARK: - Clean Settings & Logs Dialog (keeps main screen uncluttered)

    private void showSettingsDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(6));

        // Local endpoint quick copy
        String host = store.isAllowLan() ? "0.0.0.0" : "127.0.0.1";
        TextView epView = new TextView(this);
        epView.setText("SOCKS5 / HTTP  " + host + ":" + store.getListenPort() + "（點擊複製）");
        epView.setTextColor(pal.fgMuted);
        epView.setTextSize(11.5f);
        epView.setTypeface(Typeface.MONOSPACE);
        epView.setPadding(dp(12), dp(9), dp(12), dp(9));
        epView.setBackground(rippleBg(pal.muted, 9, 0, 0));
        epView.setOnClickListener(v -> {
            String ep = "socks5://127.0.0.1:" + store.getListenPort();
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("veil22", ep));
            toast("已複製 " + ep);
        });
        box.addView(epView);
        addGap(box, 12);

        box.addView(makeChoiceRow("並發連線", new int[]{1, 2, 4, 8}, "", store.getPoolConns(), v -> {
            store.setPoolConns(v);
            toast("已設為 " + v + " 條（重連生效）");
        }));
        addHairline(box, 0);
        box.addView(makeChoiceRow("單流窗口", new int[]{4, 8, 16}, "M", store.getStreamWinMB(), v -> {
            store.setStreamWinMB(v);
            toast("已設為 " + v + "M（重連生效）");
        }));
        addHairline(box, 0);

        LinearLayout portRow = new LinearLayout(this);
        portRow.setGravity(Gravity.CENTER_VERTICAL);
        portRow.setPadding(0, dp(10), 0, dp(10));
        TextView pLbl = new TextView(this);
        pLbl.setText("本地埠號");
        pLbl.setTextColor(pal.fgSub);
        pLbl.setTextSize(13.5f);
        portRow.addView(pLbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView pVal = new TextView(this);
        pVal.setText(String.valueOf(store.getListenPort()));
        pVal.setTextColor(pal.primary);
        pVal.setTextSize(13);
        pVal.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pVal.setPadding(dp(12), dp(5), dp(12), dp(5));
        pVal.setBackground(rippleBg(pal.muted, 8, 0, 0));
        pVal.setOnClickListener(v -> showPortDialog(pVal, epView));
        portRow.addView(pVal);
        box.addView(portRow);
        addHairline(box, 0);

        LinearLayout lanRow = new LinearLayout(this);
        lanRow.setGravity(Gravity.CENTER_VERTICAL);
        lanRow.setPadding(0, dp(8), 0, dp(4));
        TextView lLbl = new TextView(this);
        lLbl.setText("允許區域網 (LAN)");
        lLbl.setTextColor(pal.fgSub);
        lLbl.setTextSize(13.5f);
        lanRow.addView(lLbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(store.isAllowLan());
        int[][] st = new int[][]{new int[]{android.R.attr.state_checked}, new int[]{}};
        sw.setThumbTintList(new ColorStateList(st, new int[]{pal.primary, pal.fgMuted}));
        sw.setTrackTintList(new ColorStateList(st, new int[]{pal.primarySoft, pal.secondary}));
        sw.setOnCheckedChangeListener((b, checked) -> {
            store.setAllowLan(checked);
            String h = checked ? "0.0.0.0" : "127.0.0.1";
            epView.setText("SOCKS5 / HTTP  " + h + ":" + store.getListenPort() + "（點擊複製）");
        });
        lanRow.addView(sw);
        box.addView(lanRow);

        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle("設定")
                .setView(box)
                .setNeutralButton("執行日誌", (d, w) -> showLogsDialog())
                .setPositiveButton("完成", null)
                .create();
        styleDialog(dlg, pal.primary);
    }

    private void showLogsDialog() {
        String text = buildLogsString();
        ScrollView sv = new ScrollView(this);
        sv.setPadding(dp(18), dp(10), dp(18), dp(4));
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(pal.fgSub);
        tv.setTextSize(10.5f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setPadding(dp(12), dp(10), dp(12), dp(10));
        tv.setBackground(roundBg(pal.muted, 10, 0, 0));
        tv.setTextIsSelectable(true);
        sv.addView(tv);

        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle("執行日誌")
                .setView(sv)
                .setNeutralButton("複製", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("veil22-logs", text));
                    toast("已複製日誌");
                })
                .setPositiveButton("關閉", null)
                .create();
        styleDialog(dlg, pal.primary);
    }

    private String buildLogsString() {
        StringBuilder sb = new StringBuilder();
        if (latestApiLogs != null && latestApiLogs.length() > 0) {
            int start = Math.max(0, latestApiLogs.length() - 40);
            for (int i = start; i < latestApiLogs.length(); i++) {
                sb.append(latestApiLogs.optString(i)).append('\n');
            }
        } else {
            List<String> buf = VeilVpnService.logBuffer;
            int start = Math.max(0, buf.size() - 40);
            for (int i = start; i < buf.size(); i++) {
                sb.append(buf.get(i)).append('\n');
            }
        }
        return sb.length() == 0 ? "（暫無日誌）" : sb.toString().trim();
    }

    private interface IntConsumer { void accept(int v); }

    private View makeChoiceRow(String label, int[] options, String suffix, int current, IntConsumer onPick) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, dp(10));

        TextView lbl = new TextView(this);
        lbl.setText(label);
        lbl.setTextColor(pal.fgSub);
        lbl.setTextSize(13.5f);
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
            b.setBackground(rippleBg(sel ? pal.primary : pal.muted, 8, 0, 0));
            b.setTextColor(sel ? pal.primaryFg : pal.fgMuted);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0) lp.leftMargin = dp(5);
            group.addView(b, lp);
            btns[i] = b;
            b.setOnClickListener(v -> {
                for (int j = 0; j < btns.length; j++) {
                    boolean active = (options[j] == val);
                    btns[j].setBackground(rippleBg(active ? pal.primary : pal.muted, 8, 0, 0));
                    btns[j].setTextColor(active ? pal.primaryFg : pal.fgMuted);
                }
                onPick.accept(val);
            });
        }
        row.addView(group);
        return row;
    }

    private void confirmDeleteNode(NodeStore.Node n, boolean active) {
        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle("刪除節點")
                .setMessage("確定要移除「" + n.name + "」？")
                .setNegativeButton("取消", null)
                .setPositiveButton("刪除", (d, w) -> {
                    boolean wasOn = VeilVpnService.running && active;
                    store.deleteNode(n.id);
                    if (wasOn) stopTunnel();
                    renderNodes();
                    updateHeroNode();
                })
                .create();
        styleDialog(dlg, pal.danger);
    }

    private void styleDialog(AlertDialog dlg, int posColor) {
        dlg.show();
        if (dlg.getWindow() != null) {
            dlg.getWindow().setBackgroundDrawable(roundBg(pal.card, 16, pal.border, 1f));
        }
        if (dlg.getButton(AlertDialog.BUTTON_POSITIVE) != null)
            dlg.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(posColor);
        if (dlg.getButton(AlertDialog.BUTTON_NEGATIVE) != null)
            dlg.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(pal.fgMuted);
        if (dlg.getButton(AlertDialog.BUTTON_NEUTRAL) != null)
            dlg.getButton(AlertDialog.BUTTON_NEUTRAL).setTextColor(pal.fgSub);
    }

    private EditText makeInput(String hint, String initial, boolean mono) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(pal.fgMuted);
        et.setTextColor(pal.fg);
        et.setText(initial);
        et.setTextSize(mono ? 12f : 13.5f);
        if (mono) et.setTypeface(Typeface.MONOSPACE);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        et.setBackground(roundBg(pal.muted, 10, pal.border, 1f));
        return et;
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
                    updateHeroNode();
                    return;
                }
            }
        }
        toast("剪貼簿冇 veil22:// 連結");
        showImportDialog("");
    }

    private void showImportDialog(String initialUri) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(4));

        EditText nameEt = makeInput("備註名稱（可留空）", "", false);
        nameEt.setSingleLine(true);
        box.addView(nameEt);
        addGap(box, 10);

        EditText uriEt = makeInput("veil22://...", initialUri, true);
        uriEt.setMinLines(2);
        uriEt.setMaxLines(4);
        uriEt.setGravity(Gravity.TOP | Gravity.START);
        box.addView(uriEt);

        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle("新增節點")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("儲存", (d, w) -> {
                    NodeStore.Node n = store.addUri(uriEt.getText().toString(), nameEt.getText().toString());
                    if (n == null) {
                        toast("連結需以 veil22:// 開頭");
                    } else {
                        toast("已新增：" + n.name);
                        renderNodes();
                        updateHeroNode();
                    }
                })
                .create();
        styleDialog(dlg, pal.primary);
    }

    private void showPortDialog(TextView labelToUpdate, TextView epView) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(4));

        EditText et = makeInput("10808", String.valueOf(store.getListenPort()), true);
        et.setInputType(InputType.TYPE_CLASS_NUMBER);
        et.setSingleLine(true);
        et.setSelection(et.getText().length());
        box.addView(et);

        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle("本地埠號 (1024-65535)")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("確定", (d, w) -> {
                    try {
                        int p = Integer.parseInt(et.getText().toString().trim());
                        if (p >= 1024 && p <= 65535) {
                            store.setListenPort(p);
                            labelToUpdate.setText(String.valueOf(p));
                            String h = store.isAllowLan() ? "0.0.0.0" : "127.0.0.1";
                            epView.setText("SOCKS5 / HTTP  " + h + ":" + p + "（點擊複製）");
                            toast("已更新埠號（重連生效）");
                        }
                    } catch (Exception ignored) {
                    }
                })
                .create();
        styleDialog(dlg, pal.primary);
    }

    private void toggleConnection() {
        if (VeilVpnService.running || VeilVpnService.starting) stopTunnel();
        else startTunnel();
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
            if (resultCode == RESULT_OK) launchService(true);
            else toast("未授予 VPN 權限；可改用本地代理");
        }
    }

    private void launchService(boolean vpnMode) {
        optimisticStartUntil = System.currentTimeMillis() + 1800;
        VeilVpnService.lastError = "";
        Intent i = new Intent(this, VeilVpnService.class)
                .setAction(VeilVpnService.ACTION_START)
                .putExtra(VeilVpnService.EXTRA_VPN_MODE, vpnMode);
        startForegroundService(i);
        refreshState();
        ui.postDelayed(this::refreshState, 260);
    }

    private void stopTunnel() {
        optimisticStartUntil = 0;
        Intent i = new Intent(this, VeilVpnService.class).setAction(VeilVpnService.ACTION_STOP);
        startService(i);
        ui.postDelayed(this::refreshState, 160);
    }

    private void refreshState() {
        boolean on = VeilVpnService.running;
        String err = VeilVpnService.lastError;
        boolean hasErr = err != null && !err.isEmpty() && !on;
        boolean connecting = !on && !hasErr && (VeilVpnService.starting || System.currentTimeMillis() < optimisticStartUntil);

        if (on) optimisticStartUntil = 0;

        if (hasErr) {
            errorBanner.setText(err);
            errorBanner.setVisibility(View.VISIBLE);
        } else {
            errorBanner.setVisibility(View.GONE);
        }

        if (connecting) {
            powerBtn.setState(STATE_STARTING);
            heroStateView.setText("正在連線…");
            heroStateView.setTextColor(pal.warn);
            statusDot.setBackground(roundBg(pal.warn, 3, 0, 0));
            statusTopText.setText("連線中");
            statusTopText.setTextColor(pal.warn);
            statsBar.setVisibility(View.GONE);
            return;
        }

        if (!on) {
            powerBtn.setState(hasErr ? STATE_ERROR : STATE_IDLE);
            heroStateView.setText(hasErr ? "連線異常" : "點擊連線");
            heroStateView.setTextColor(hasErr ? pal.danger : pal.fg);
            statusDot.setBackground(roundBg(hasErr ? pal.danger : pal.fgMuted, 3, 0, 0));
            statusTopText.setText(hasErr ? "異常" : "未連線");
            statusTopText.setTextColor(hasErr ? pal.danger : pal.fgMuted);
            statsBar.setVisibility(View.GONE);
            return;
        }

        powerBtn.setState(STATE_CONNECTED);
        heroStateView.setText("已連線");
        heroStateView.setTextColor(pal.fg);
        statusDot.setBackground(roundBg(pal.statusOk, 3, 0, 0));
        statusTopText.setTextColor(pal.fgSub);
        statsBar.setVisibility(View.VISIBLE);

        final int port = VeilVpnService.statsPort;
        final String token = VeilVpnService.statsToken;
        if (port <= 0) return;

        io.execute(() -> {
            try {
                URL url = new URL("http://127.0.0.1:" + port + "/status?logs=1");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(900);
                conn.setReadTimeout(900);
                conn.setRequestProperty("Authorization", "Bearer " + token);
                if (conn.getResponseCode() == 200) {
                    JSONObject o = new JSONObject(readAll(conn));
                    long upSec = o.optLong("uptime_sec", 0);
                    double rxRate = o.optDouble("rx_rate_bps", 0);
                    double txRate = o.optDouble("tx_rate_bps", 0);
                    long ping = o.optLong("ping_ms", 0);
                    if (ping > 0) lastPingMs = ping;
                    latestApiLogs = o.optJSONArray("logs");

                    ui.post(() -> {
                        if (!VeilVpnService.running) return;
                        statusTopText.setText(formatUptime(upSec));
                        rxText.setText("↓ " + formatRate(rxRate));
                        txText.setText("↑ " + formatRate(txRate));
                        pingBtn.setText(lastPingMs > 0 ? (lastPingMs + " ms") : "測速");
                        pingBtn.setTextColor(lastPingMs > 0 ? pal.statusOk : pal.primary);
                    });
                }
                conn.disconnect();
            } catch (Exception ignored) {
            }
        });
    }

    private void triggerPing() {
        if (!VeilVpnService.running || VeilVpnService.statsPort <= 0) return;
        pingBtn.setText("…");
        pingBtn.setTextColor(pal.warn);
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
                JSONObject o = new JSONObject(readAll(conn));
                boolean ok = o.optBoolean("ok", false);
                long ms = o.optLong("ping_ms", 0);
                conn.disconnect();
                ui.post(() -> {
                    if (ok) {
                        lastPingMs = ms;
                        pingBtn.setText(ms + " ms");
                        pingBtn.setTextColor(ms < 200 ? pal.statusOk : pal.warn);
                    } else {
                        pingBtn.setText("失敗");
                        pingBtn.setTextColor(pal.danger);
                    }
                });
            } catch (Exception e) {
                ui.post(() -> {
                    pingBtn.setText("逾時");
                    pingBtn.setTextColor(pal.danger);
                });
            }
        });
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

    private static String formatRate(double bps) {
        if (bps < 1024) return String.format(Locale.US, "%.0f B/s", Math.max(0, bps));
        if (bps < 1024 * 1024) return String.format(Locale.US, "%.1f KB/s", bps / 1024);
        return String.format(Locale.US, "%.1f MB/s", bps / (1024 * 1024));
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
