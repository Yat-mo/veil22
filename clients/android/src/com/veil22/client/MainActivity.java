package com.veil22.client;

import android.Manifest;
import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static com.veil22.client.VeilWidgets.CapsuleBarView;
import static com.veil22.client.VeilWidgets.Palette;
import static com.veil22.client.VeilWidgets.SpeedChartView;

/**
 * Veil22 Android client — native Material 3 (Material You dynamic colour, Google Sans type scale,
 * M3 navigation bar, Pixel-Settings expressive groups). Framework views only, no AndroidX.
 */
public class MainActivity extends Activity implements MoreDialogs.Host {
    private static final int REQ_VPN = 1001;
    private static final int REQ_NOTIF = 1002;

    private static final int TAB_HOME = 0, TAB_NODES = 1, TAB_RULES = 2, TAB_MORE = 3;
    private static final int SUB_NONE = 0, SUB_CONNS = 1, SUB_LOGS = 2;

    private static final String[] ROUTE_KEYS = {"rule", "global", "direct"};
    private static final String[] ROUTE_LABELS = {"規則", "全局", "直連"};
    private static final String[] ROUTE_DESC = {
            "大陸域名與 IP 直連，其餘經代理。日常推薦。",
            "所有流量經代理，只保留私有網段直連。",
            "全部直連，隧道保持待命以便即時切換。",
    };

    private static final int[] NAV_ICON = {R.drawable.ms_home, R.drawable.ms_public, R.drawable.ms_alt_route, R.drawable.ms_settings};
    private static final int[] NAV_ICON_ON = {R.drawable.ms_home_fill, R.drawable.ms_public, R.drawable.ms_alt_route, R.drawable.ms_settings_fill};
    private static final String[] NAV_LABEL = {"首頁", "節點", "分流", "設定"};

    private NodeStore store;
    private M3Theme t;
    private Ui u;
    private Palette pal;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService pollExec = Executors.newSingleThreadExecutor();
    private final ExecutorService actionExec = Executors.newFixedThreadPool(3);
    private final ExecutorService pingPool = Executors.newFixedThreadPool(6);
    private final AtomicBoolean pollInFlight = new AtomicBoolean(false);
    private final AtomicInteger pingGen = new AtomicInteger(0);

    private int tab = TAB_HOME;
    private int sub = SUB_NONE;
    private int insetTop, insetBottom, insetLeft, insetRight;

    // ---- shell
    private FrameLayout root;
    private ScrollView pageScroll;
    private LinearLayout page;
    private LinearLayout topBar, topActions;
    private FrameLayout topBack;
    private TextView topTitle;
    private LinearLayout navBar;
    private final View[] navIndicator = new View[4];
    private final ImageView[] navIcons = new ImageView[4];
    private final TextView[] navLabels = new TextView[4];
    private View fab;
    private TextView snack;
    private boolean topScrolled = false;

    // ---- home
    private LinearLayout heroCard, errorBanner;
    private TextView errorText;
    private M3Widgets.ConnectOrb orb;
    private TextView heroPill, heroTitle, heroSub, heroNodeText;
    private LinearLayout heroNodeChip;
    private ImageView heroNodeChev;
    private int heroLook = -1;
    private ValueAnimator heroAnim, topBarAnim;
    private Boolean lastVpnChipMode = null, lastLanChipMode = null;
    private boolean idleChartsZeroed = false;
    private boolean pinging = false;
    private Ui.Segmented routeSeg;
    private TextView vpnChip, lanChip;
    private TextView rxText, txText, pingPill;
    private M3Widgets.DualChartView chart;
    private TextView sumTotal, upTotal, downTotal;
    private M3Widgets.SplitBar trafficBar;
    private TextView activeConnsText, connsDetail;
    private CapsuleBarView connBars;
    private TextView ipFlag, ipText, ipSub;
    private ImageView ipEyeIcon;
    private ImageView ipFlagIcon;
    private TextView memText, lanIpText;
    private SpeedChartView memChart;

    // ---- nodes
    private LinearLayout nodeList;
    private String nodeQuery = "";
    private boolean sortByLatency = false;
    private TextView sortDefaultChip, sortLatencyChip;
    private final Map<String, Integer> latency = new HashMap<>();   // -2 testing, -1 failed
    private final Map<String, TextView> latencyViews = new HashMap<>();
    private boolean autoTested = false;

    // ---- rules
    private Ui.Segmented routeSegRules;
    private TextView routeDesc;
    private TextView statIpv4, statDomain, statCustom, statsHint;
    private EditText ruleTestInput;
    private boolean ruleTestUdp = false;
    private LinearLayout ruleResult;
    private TextView ruleResultPill, ruleResultTarget, ruleResultRule;
    private View customRulesItem, dnsItem;

    // ---- settings
    private View connModeItem, poolItem, winItem, portItem, perAppItem, themeItem;
    private Switch lanSwitch, maskSwitch;

    // ---- sub pages
    private LinearLayout connList;
    private LinearLayout connCountsRow;
    private TextView logText;

    // ---- runtime state
    private long lastPingMs = 0;
    private long lastUptime = 0;
    private long optimisticStartUntil = 0;
    private boolean hasStatus = false;
    private JSONObject ipInfo = null;
    private boolean checkingIP = false;
    private String ipError = null;
    private volatile JSONArray latestLogs = null;
    private String lastConnJson = "";
    private String lastLogText = "";
    private int pollTick = 0;
    private boolean suppressSwitch = false;
    private String lanIpCache = null;
    private boolean lanIpResolved = false;
    private JSONObject lastStatus = null;

    private final Runnable pollTask = new Runnable() {
        @Override
        public void run() {
            refreshState();
            ui.postDelayed(this, 1000);
        }
    };

    // ====================================================================== lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new NodeStore(this);
        t = M3Theme.of(this, store.getThemeMode(), store.isDynamicColor());
        u = new Ui(this, t);
        pal = Palette.of(t);
        if (savedInstanceState != null) {
            tab = savedInstanceState.getInt("tab", TAB_HOME);
            sub = savedInstanceState.getInt("sub", SUB_NONE);
        }
        configureEdgeToEdge();
        setContentView(buildRootView());
        if (savedInstanceState == null) {
            handleIncomingIntent(getIntent());
        }
        maybeAskNotificationPermission();
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("tab", tab);
        out.putInt("sub", sub);
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdge() {
        Window w = getWindow();
        w.setStatusBarColor(Color.TRANSPARENT);
        w.setNavigationBarColor(Color.TRANSPARENT);
        w.getDecorView().setBackgroundColor(t.surface);
        if (Build.VERSION.SDK_INT >= 29) w.setNavigationBarContrastEnforced(false);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            w.setDecorFitsSystemWindows(false);
            WindowInsetsController ctrl = w.getInsetsController();
            if (ctrl != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                ctrl.setSystemBarsAppearance(t.dark ? 0 : mask, mask);
            }
        } else {
            int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
            if (!t.dark) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
            w.getDecorView().setSystemUiVisibility(flags);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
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
        ui.removeCallbacksAndMessages(null);
        if (heroAnim != null) { heroAnim.cancel(); heroAnim = null; }
        if (topBarAnim != null) { topBarAnim.cancel(); topBarAnim = null; }
        pollExec.shutdownNow();
        actionExec.shutdownNow();
        pingPool.shutdownNow();
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (sub != SUB_NONE) {
            openSub(SUB_NONE);
        } else if (tab != TAB_HOME) {
            switchTab(TAB_HOME);
        } else {
            super.onBackPressed();
        }
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data != null && "veil22".equalsIgnoreCase(data.getScheme())) {
            intent.setData(null);
            NodeStore.Node added = store.addUri(data.toString(), null);
            if (added != null) {
                toast("已匯入：" + added.name);
                if (nodeList != null) renderNodes();
            }
        }
    }

    private void runAction(Runnable r) {
        if (!actionExec.isShutdown()) {
            try { actionExec.execute(r); } catch (Exception ignored) {}
        }
    }

    private void maybeAskNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
    }

    // ====================================================================== shell

    private View buildRootView() {
        root = new FrameLayout(this);
        root.setBackgroundColor(t.surface);

        pageScroll = new ScrollView(this);
        pageScroll.setFillViewport(true);
        pageScroll.setVerticalScrollBarEnabled(false);
        pageScroll.setClipToPadding(false);
        pageScroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        page = u.col();
        pageScroll.addView(page, new ViewGroup.LayoutParams(-1, -2));
        root.addView(pageScroll, new FrameLayout.LayoutParams(-1, -1));
        pageScroll.setOnScrollChangeListener((v, x, y, ox, oy) -> setTopScrolled(y > dp(4)));

        buildTopBar();
        buildFab();
        buildNavBar();
        buildSnack();
        buildPage(false);

        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                insetTop = sys.top;
                insetBottom = sys.bottom;
                insetLeft = sys.left;
                insetRight = sys.right;
            } else {
                insetTop = legacyTop(insets);
                insetBottom = legacyBot(insets);
                insetLeft = legacyLeft(insets);
                insetRight = legacyRight(insets);
            }
            applyInsets();
            return insets;
        });
        return root;
    }

    @SuppressWarnings("deprecation")
    private static int legacyTop(WindowInsets in) { return in.getSystemWindowInsetTop(); }
    @SuppressWarnings("deprecation")
    private static int legacyBot(WindowInsets in) { return in.getSystemWindowInsetBottom(); }
    @SuppressWarnings("deprecation")
    private static int legacyLeft(WindowInsets in) { return in.getSystemWindowInsetLeft(); }
    @SuppressWarnings("deprecation")
    private static int legacyRight(WindowInsets in) { return in.getSystemWindowInsetRight(); }

    private int navHeight() { return dp(80) + insetBottom; }

    private void applyInsets() {
        int topH = dp(64) + insetTop;
        page.setPadding(dp(16) + insetLeft, topH + dp(4), dp(16) + insetRight, navHeight() + dp(sub == SUB_NONE && tab == TAB_NODES ? 96 : 24));
        FrameLayout.LayoutParams tl = (FrameLayout.LayoutParams) topBar.getLayoutParams();
        tl.height = topH;
        topBar.setLayoutParams(tl);
        topBar.setPadding(dp(4) + insetLeft, insetTop, dp(4) + insetRight, 0);
        FrameLayout.LayoutParams nl = (FrameLayout.LayoutParams) navBar.getLayoutParams();
        nl.height = navHeight();
        navBar.setLayoutParams(nl);
        navBar.setPadding(insetLeft, 0, insetRight, insetBottom);
        FrameLayout.LayoutParams fl = (FrameLayout.LayoutParams) fab.getLayoutParams();
        fl.bottomMargin = navHeight() + dp(16);
        fl.rightMargin = dp(16) + insetRight;
        fab.setLayoutParams(fl);
        FrameLayout.LayoutParams sl = (FrameLayout.LayoutParams) snack.getLayoutParams();
        sl.bottomMargin = navHeight() + dp(12);
        sl.leftMargin = dp(12) + insetLeft;
        sl.rightMargin = dp(12) + insetRight;
        snack.setLayoutParams(sl);
    }

    private void buildTopBar() {
        topBar = u.row();
        topBar.setBackgroundColor(t.surface);
        topBack = u.iconButton(R.drawable.ms_arrow_back, 0, "返回", v -> onBackPressed());
        ((ImageView) topBack.getTag()).setImageTintList(android.content.res.ColorStateList.valueOf(t.onSurface));
        topBar.addView(topBack);
        topTitle = u.text("", M3Theme.TITLE_L, t.onSurface);
        topTitle.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 24);
        topTitle.setSingleLine(true);
        topTitle.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams tp = u.lpWeight(1);
        tp.leftMargin = dp(12);
        topBar.addView(topTitle, tp);
        topActions = u.row();
        topBar.addView(topActions);
        root.addView(topBar, new FrameLayout.LayoutParams(-1, dp(64), Gravity.TOP));
    }

    private void setTopBar(String title, boolean back, View... actions) {
        topTitle.setText(title);
        topBack.setVisibility(back ? View.VISIBLE : View.GONE);
        ((LinearLayout.LayoutParams) topTitle.getLayoutParams()).leftMargin = dp(back ? 4 : 12);
        topTitle.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, back ? 22 : 24);
        topActions.removeAllViews();
        for (View a : actions) topActions.addView(a);
    }

    private void setTopScrolled(boolean s) {
        if (s == topScrolled) return;
        topScrolled = s;
        if (topBarAnim != null) topBarAnim.cancel();
        topBarAnim = ValueAnimator.ofObject(new ArgbEvaluator(),
                s ? t.surface : t.surfaceContainer, s ? t.surfaceContainer : t.surface);
        topBarAnim.setDuration(200);
        topBarAnim.addUpdateListener(v -> {
            if (topBar != null) topBar.setBackgroundColor((int) v.getAnimatedValue());
        });
        topBarAnim.start();
    }

    private View action(int icon, String desc, View.OnClickListener l) {
        FrameLayout b = u.iconButton(icon, 0, desc, l);
        ((ImageView) b.getTag()).setImageTintList(android.content.res.ColorStateList.valueOf(t.onSurfaceVariant));
        return b;
    }

    private void buildNavBar() {
        navBar = u.row();
        navBar.setGravity(Gravity.TOP);
        navBar.setBackgroundColor(t.surfaceContainer);
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            LinearLayout item = u.col();
            item.setGravity(Gravity.CENTER_HORIZONTAL);
            item.setPadding(0, dp(12), 0, dp(16));
            FrameLayout ind = new FrameLayout(this);
            View pill = new View(this);
            pill.setBackground(u.shape(t.secondaryContainer, 16));
            ind.addView(pill, new FrameLayout.LayoutParams(dp(64), dp(32), Gravity.CENTER));
            ImageView ic = new ImageView(this);
            ind.addView(ic, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
            item.addView(ind, new LinearLayout.LayoutParams(dp(64), dp(32)));
            TextView lb = u.text(NAV_LABEL[i], M3Theme.LABEL_M, t.onSurfaceVariant);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.topMargin = dp(4);
            item.addView(lb, lp);
            item.setClickable(true);
            item.setBackground(u.rippleBorderless(t.onSurface));
            item.setContentDescription(NAV_LABEL[i]);
            item.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
                if (sub != SUB_NONE && tab == idx) openSub(SUB_NONE);
                else switchTab(idx);
            });
            navBar.addView(item, new LinearLayout.LayoutParams(0, -1, 1f));
            navIndicator[i] = pill;
            navIcons[i] = ic;
            navLabels[i] = lb;
        }
        root.addView(navBar, new FrameLayout.LayoutParams(-1, dp(80), Gravity.BOTTOM));
        styleNav(false);
    }

    private void styleNav(boolean animate) {
        for (int i = 0; i < 4; i++) {
            boolean on = tab == i;
            navIcons[i].setImageResource(on ? NAV_ICON_ON[i] : NAV_ICON[i]);
            u.tint(navIcons[i], on ? t.onSecondaryContainer : t.onSurfaceVariant);
            navLabels[i].setTextColor(on ? t.onSurface : t.onSurfaceVariant);
            navLabels[i].setTypeface(on ? M3Theme.typeface(M3Theme.LABEL_L) : M3Theme.typeface(M3Theme.BODY_S));
            View p = navIndicator[i];
            p.animate().cancel();
            if (on) {
                p.setVisibility(View.VISIBLE);
                if (animate) {
                    p.setScaleX(0.35f);
                    p.setAlpha(0.4f);
                    p.animate().scaleX(1f).alpha(1f).setDuration(380).setInterpolator(M3Widgets.EMPHASIZED).start();
                } else {
                    p.setScaleX(1f);
                    p.setAlpha(1f);
                }
            } else {
                p.setVisibility(View.INVISIBLE);
            }
        }
    }

    private void buildFab() {
        fab = u.extendedFab("新增節點", R.drawable.ms_add, v -> MoreDialogs.showImportNode(this, ""));
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM | Gravity.END);
        root.addView(fab, lp);
        fab.setVisibility(View.GONE);
    }

    private void buildSnack() {
        snack = u.text("", M3Theme.BODY_M, t.inverseOnSurface);
        snack.setBackground(u.shape(t.inverseSurface, 8));
        snack.setPadding(dp(16), dp(14), dp(16), dp(14));
        snack.setElevation(dp(6));
        snack.setVisibility(View.GONE);
        root.addView(snack, new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM));
    }

    private final Runnable hideSnack = () -> snack.animate().alpha(0f).translationY(dp(12)).setDuration(180)
            .withEndAction(() -> snack.setVisibility(View.GONE)).start();

    private void switchTab(int idx) {
        if (tab == idx && sub == SUB_NONE) {
            pageScroll.smoothScrollTo(0, 0);
            return;
        }
        tab = idx;
        sub = SUB_NONE;
        styleNav(true);
        buildPage(true);
    }

    private void openSub(int s) {
        sub = s;
        buildPage(true);
    }

    private void buildPage(boolean animate) {
        clearPageRefs();
        page.removeAllViews();
        topScrolled = false;
        topBar.setBackgroundColor(t.surface);
        if (sub == SUB_CONNS) buildConnsPage();
        else if (sub == SUB_LOGS) buildLogsPage();
        else {
            switch (tab) {
                case TAB_NODES: buildNodesPage(); break;
                case TAB_RULES: buildRulesPage(); break;
                case TAB_MORE: buildSettingsPage(); break;
                default: buildHomePage(); break;
            }
        }
        boolean showFab = sub == SUB_NONE && tab == TAB_NODES;
        fab.setVisibility(showFab ? View.VISIBLE : View.GONE);
        if (showFab && animate) {
            fab.setScaleX(0.6f);
            fab.setScaleY(0.6f);
            fab.setAlpha(0f);
            fab.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(300).setInterpolator(M3Widgets.EMPHASIZED_DECEL).start();
        }
        applyInsets();
        pageScroll.scrollTo(0, 0);
        if (animate) {
            // M3 fade-through
            page.setAlpha(0f);
            page.setTranslationY(dp(10));
            page.animate().alpha(1f).translationY(0).setDuration(260).setStartDelay(30)
                    .setInterpolator(M3Widgets.EMPHASIZED_DECEL).start();
        }
        refreshState();
    }

    private void clearPageRefs() {
        if (heroAnim != null) { heroAnim.cancel(); heroAnim = null; }
        heroCard = null; errorBanner = null; errorText = null; orb = null;
        heroPill = null; heroTitle = null; heroSub = null; heroNodeText = null; heroNodeChip = null; heroNodeChev = null;
        heroLook = -1;
        lastVpnChipMode = null; lastLanChipMode = null;
        idleChartsZeroed = false;
        routeSeg = null; vpnChip = null; lanChip = null;
        rxText = null; txText = null; pingPill = null; chart = null;
        sumTotal = null; upTotal = null; downTotal = null; trafficBar = null;
        activeConnsText = null; connsDetail = null; connBars = null;
        ipFlag = null; ipText = null; ipSub = null; ipEyeIcon = null; ipFlagIcon = null;
        memText = null; lanIpText = null; memChart = null;
        nodeList = null; sortDefaultChip = null; sortLatencyChip = null;
        latencyViews.clear();
        routeSegRules = null; routeDesc = null;
        statIpv4 = null; statDomain = null; statCustom = null; statsHint = null;
        ruleTestInput = null; ruleResult = null; ruleResultPill = null; ruleResultTarget = null; ruleResultRule = null;
        customRulesItem = null; dnsItem = null;
        connModeItem = null; poolItem = null; winItem = null; portItem = null; perAppItem = null;
        themeItem = null;
        lanSwitch = null; maskSwitch = null;
        connList = null; connCountsRow = null; logText = null;
    }

    // ====================================================================== Host (MoreDialogs)

    @Override public int dp(int v) { return u.dp(v); }
    private int dp(float v) { return u.dp(v); }

    @Override
    public Drawable rippleBg(int fill, float radiusDp, int strokeColor, float strokeDp) {
        return u.ripple(u.shape(fill, radiusDp, strokeColor, strokeDp), t.onSurface, radiusDp);
    }

    @Override
    public int dialogTheme() {
        return t.dark ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
    }

    @Override
    public void styleDialog(AlertDialog dlg, int posColor) {
        dlg.show();
        if (dlg.getWindow() != null) {
            dlg.getWindow().setBackgroundDrawable(new InsetDrawable(u.shape(t.surfaceContainerHigh, 28), dp(16)));
        }
        int[] which = {AlertDialog.BUTTON_POSITIVE, AlertDialog.BUTTON_NEGATIVE, AlertDialog.BUTTON_NEUTRAL};
        for (int w : which) {
            android.widget.Button b = dlg.getButton(w);
            if (b == null) continue;
            b.setTextColor(w == AlertDialog.BUTTON_POSITIVE ? posColor : t.primary);
            b.setTypeface(M3Theme.typeface(M3Theme.LABEL_L));
            b.setAllCaps(false);
        }
        int titleId = getResources().getIdentifier("alertTitle", "id", "android");
        if (titleId != 0) {
            View tv = dlg.findViewById(titleId);
            if (tv instanceof TextView) u.style((TextView) tv, M3Theme.HEADLINE_S, t.onSurface);
        }
    }

    @Override
    public EditText makeInput(String hint, String initial, boolean mono) {
        return u.field(hint, initial, mono);
    }

    @Override public Context ctx() { return this; }
    @Override public Palette pal() { return pal; }
    @Override public NodeStore store() { return store; }

    @Override
    public void onNodesChanged() {
        if (nodeList != null) renderNodes();
        refreshState();
    }

    @Override
    public void onSettingsChanged() {
        refreshSettingValues();
        refreshState();
    }

    @Override
    public void applyRulesHot() {
        store.writeRulesFile();
        if (VeilVpnService.running && VeilVpnService.statsPort > 0) {
            final String body = store.buildRuleOptionsJson().toString();
            runAction(() -> {
                try {
                    api("POST", "/rules", body);
                    ui.post(() -> toast("規則已即時生效"));
                } catch (Exception e) {
                    ui.post(() -> toast("已保存，重連後生效"));
                }
            });
        } else {
            toast("已保存，連線後生效");
        }
    }

    @Override
    public void toast(String msg) {
        ui.removeCallbacks(hideSnack);
        snack.animate().cancel();
        snack.setText(msg);
        if (snack.getVisibility() != View.VISIBLE) {
            snack.setVisibility(View.VISIBLE);
            snack.setAlpha(0f);
            snack.setTranslationY(dp(12));
        }
        snack.animate().alpha(1f).translationY(0).setDuration(220).setInterpolator(M3Widgets.EMPHASIZED_DECEL).start();
        ui.postDelayed(hideSnack, 2600);
    }

    // ====================================================================== small builders

    private void add(View v, float topDp) {
        LinearLayout.LayoutParams p = u.lpMatchWrap();
        p.topMargin = dp(topDp);
        page.addView(v, p);
    }

    private LinearLayout card() {
        return u.card(t.surfaceContainer, 24, 20);
    }

    private TextView tnum(TextView tv) {
        tv.setFontFeatureSettings("tnum");
        return tv;
    }

    private LinearLayout cardHeader(int icon, String title, View trailing) {
        LinearLayout h = u.row();
        h.addView(u.icon(icon, 20, t.primary));
        TextView tv = u.text(title, M3Theme.TITLE_S, t.onSurfaceVariant);
        LinearLayout.LayoutParams p = u.lpWeight(1);
        p.leftMargin = dp(10);
        h.addView(tv, p);
        if (trailing != null) h.addView(trailing);
        return h;
    }

    private LinearLayout twoUp(View a, View b) {
        LinearLayout r = u.row();
        r.setBaselineAligned(false);
        r.setGravity(Gravity.TOP);
        LinearLayout.LayoutParams la = new LinearLayout.LayoutParams(0, -1, 1f);
        la.rightMargin = dp(6);
        r.addView(a, la);
        LinearLayout.LayoutParams lb = new LinearLayout.LayoutParams(0, -1, 1f);
        lb.leftMargin = dp(6);
        r.addView(b, lb);
        return r;
    }

    private TextView latencyPill(String label, int fg, int bg) {
        TextView p = u.pill(label, fg, bg);
        tnum(p);
        return p;
    }

    private Switch nativeSwitch(boolean checked) {
        Switch sw = new Switch(this);
        sw.setChecked(checked);
        sw.setShowText(false);
        return sw;
    }

    /** List item whose trailing switch mirrors the whole row tap. */
    private LinearLayout switchItem(int icon, String title, String supporting, Switch sw) {
        LinearLayout r = u.listItem(icon, title, supporting, sw, v -> sw.toggle());
        return r;
    }

    private LinearLayout navItem(int icon, String title, String supporting, View.OnClickListener l) {
        return u.listItem(icon, title, supporting, u.icon(R.drawable.ms_chevron_right, 24, t.onSurfaceVariant), l);
    }

    private LinearLayout valueItem(int icon, String title, String supporting, View.OnClickListener l) {
        return u.listItem(icon, title, supporting, null, l);
    }

    private static void setSupporting(View item, String s) {
        if (item == null) return;
        TextView tv = Ui.supportingOf(item);
        if (tv != null) tv.setText(s);
    }

    private void copy(String label, String text, String msg) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText(label, text));
        toast(msg);
    }

    private interface Picked { void on(int idx); }

    private void singleChoice(String title, String[] labels, int selected, Picked cb) {
        AlertDialog dlg = new AlertDialog.Builder(this, dialogTheme())
                .setTitle(title)
                .setSingleChoiceItems(labels, selected, (d, w) -> {
                    d.dismiss();
                    if (w != selected) cb.on(w);
                })
                .setNegativeButton("取消", null)
                .create();
        styleDialog(dlg, t.primary);
    }

    // ====================================================================== 1. Home

    private void buildHomePage() {
        setTopBar("Veil22", false,
                action(R.drawable.ms_content_copy, "複製 SOCKS5 位址", v -> copyEndpoint()));

        // error banner (M3 errorContainer card)
        errorBanner = u.row();
        errorBanner.setGravity(Gravity.TOP);
        errorBanner.setBackground(u.shape(t.errorContainer, 16));
        errorBanner.setPadding(dp(16), dp(14), dp(16), dp(14));
        errorBanner.addView(u.icon(R.drawable.ms_error, 20, t.onErrorContainer));
        errorText = u.text("", M3Theme.BODY_M, t.onErrorContainer);
        LinearLayout.LayoutParams ep = u.lpWeight(1);
        ep.leftMargin = dp(12);
        errorBanner.addView(errorText, ep);
        errorBanner.setVisibility(View.GONE);
        add(errorBanner, 4);

        add(buildHero(), 8);
        add(buildModeBlock(), 12);
        add(buildSpeedCard(), 12);
        add(twoUp(buildTrafficCard(), buildConnsCard()), 12);
        add(buildIpCard(), 12);
        add(buildDeviceCard(), 12);

        LinearLayout chips = u.row();
        chips.addView(u.assistChip("複製 SOCKS5", R.drawable.ms_link, v -> copyEndpoint()));
        chips.addView(u.space(8, 1));
        chips.addView(u.assistChip("Bettbox YAML", R.drawable.ms_share, v -> copyYaml()));
        add(chips, 16);
    }

    private View buildHero() {
        heroCard = u.col();
        heroCard.setGravity(Gravity.CENTER_HORIZONTAL);
        heroCard.setPadding(dp(20), dp(20), dp(20), dp(20));
        heroCard.setBackground(u.shape(t.surfaceContainer, 28));

        heroPill = u.pill("", t.onSurfaceVariant, t.surfaceContainerHighest);
        heroCard.addView(heroPill, new LinearLayout.LayoutParams(-2, -2));

        orb = new M3Widgets.ConnectOrb(this, t);
        orb.setOnClickListener(v -> toggleConnection());
        LinearLayout.LayoutParams op = new LinearLayout.LayoutParams(dp(176), dp(176));
        op.topMargin = dp(4);
        heroCard.addView(orb, op);

        heroTitle = tnum(u.text("", M3Theme.DISPLAY_S, t.onSurface));
        heroTitle.setGravity(Gravity.CENTER);
        heroTitle.setSingleLine(true);
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(-2, -2);
        tp.topMargin = dp(2);
        heroCard.addView(heroTitle, tp);

        heroSub = tnum(u.text("", M3Theme.BODY_M, t.onSurfaceVariant));
        heroSub.setGravity(Gravity.CENTER);
        heroSub.setSingleLine(true);
        heroSub.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(-2, -2);
        sp.topMargin = dp(6);
        heroCard.addView(heroSub, sp);

        heroNodeChip = u.row();
        heroNodeChip.setMinimumHeight(dp(48));
        heroNodeChip.setPadding(dp(20), 0, dp(14), 0);
        heroNodeText = u.text("", M3Theme.LABEL_L, t.onSurface);
        heroNodeText.setSingleLine(true);
        heroNodeText.setEllipsize(TextUtils.TruncateAt.END);
        heroNodeText.setMaxWidth(dp(230));
        heroNodeChip.addView(heroNodeText);
        heroNodeChev = u.icon(R.drawable.ms_chevron_right, 20, t.onSurfaceVariant);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(dp(20), dp(20));
        cp.leftMargin = dp(6);
        heroNodeChip.addView(heroNodeChev, cp);
        heroNodeChip.setClickable(true);
        heroNodeChip.setOnClickListener(v -> switchTab(TAB_NODES));
        LinearLayout.LayoutParams np = new LinearLayout.LayoutParams(-2, -2);
        np.topMargin = dp(16);
        heroCard.addView(heroNodeChip, np);
        return heroCard;
    }

    /** 0 idle, 1 starting, 2 connected, 3 error */
    private void styleHero(int look) {
        if (heroCard == null || look == heroLook) return;
        int fromBg = heroLook == 2 ? t.primaryContainer : t.surfaceContainer;
        heroLook = look;
        boolean on = look == 2;
        int bg = on ? t.primaryContainer : t.surfaceContainer;
        int fg = on ? t.onPrimaryContainer : t.onSurface;
        int fgSub = on ? M3Theme.alpha(t.onPrimaryContainer, 0.78f) : t.onSurfaceVariant;
        if (heroAnim != null) heroAnim.cancel();
        final GradientDrawable cardBg = (heroCard.getBackground() instanceof GradientDrawable)
                ? (GradientDrawable) heroCard.getBackground()
                : u.shape(fromBg, 28);
        heroCard.setBackground(cardBg);
        heroAnim = ValueAnimator.ofObject(new ArgbEvaluator(), fromBg, bg);
        heroAnim.setDuration(450);
        heroAnim.setInterpolator(M3Widgets.EMPHASIZED);
        heroAnim.addUpdateListener(v -> {
            if (heroCard == null) {
                v.cancel();
                return;
            }
            cardBg.setColor((int) v.getAnimatedValue());
        });
        heroAnim.start();
        heroTitle.setTextColor(look == 3 ? t.error : fg);
        heroSub.setTextColor(fgSub);
        heroNodeText.setTextColor(fg);
        u.tint(heroNodeChev, fgSub);
        int chipBg = on ? M3Theme.alpha(t.onPrimaryContainer, 0.10f) : t.surfaceContainerHighest;
        heroNodeChip.setBackground(u.ripple(chipBg, fg, 24));
        switch (look) {
            case 2: u.stylePill(heroPill, "● 已保護", t.onPrimary, t.primary); break;
            case 1: u.stylePill(heroPill, "連線中…", t.onWarnContainer, t.warnContainer); break;
            case 3: u.stylePill(heroPill, "連線異常", t.onErrorContainer, t.errorContainer); break;
            default: u.stylePill(heroPill, "未連線", t.onSurfaceVariant, t.surfaceContainerHighest); break;
        }
    }

    private View buildModeBlock() {
        LinearLayout c = u.col();
        routeSeg = u.new Segmented(ROUTE_LABELS, idx -> switchRouteMode(ROUTE_KEYS[idx]));
        routeSeg.setSelected(routeIndex());
        c.addView(routeSeg.view, u.lpMatchWrap());

        LinearLayout chips = u.row();
        vpnChip = u.chip("", false, v -> toggleConnMode());
        chips.addView(vpnChip);
        chips.addView(u.space(8, 1));
        lanChip = u.chip("區網共享", store.isAllowLan(), v -> toggleLan());
        chips.addView(lanChip);
        LinearLayout.LayoutParams p = u.lpMatchWrap();
        p.topMargin = dp(12);
        c.addView(chips, p);
        styleModeChips();
        return c;
    }

    private void styleModeChips() {
        boolean vpn = store.isVpnMode();
        if (vpnChip != null && (lastVpnChipMode == null || lastVpnChipMode != vpn)) {
            lastVpnChipMode = vpn;
            vpnChip.setText(vpn ? "VPN 模式" : "本地代理");
            u.styleChip(vpnChip, true);
        }
        boolean lan = store.isAllowLan();
        if (lanChip != null && (lastLanChipMode == null || lastLanChipMode != lan)) {
            lastLanChipMode = lan;
            u.styleChip(lanChip, lan);
        }
    }

    private int routeIndex() {
        String cur = store.getRouteMode();
        for (int i = 0; i < ROUTE_KEYS.length; i++) if (ROUTE_KEYS[i].equals(cur)) return i;
        return 0;
    }

    private View buildSpeedCard() {
        LinearLayout c = card();
        pingPill = latencyPill("測延遲", t.onSecondaryContainer, t.secondaryContainer);
        pingPill.setClickable(true);
        pingPill.setOnClickListener(v -> triggerPing());
        c.addView(cardHeader(R.drawable.ms_speed, "即時速度", pingPill));

        LinearLayout nums = u.row();
        nums.setPadding(0, dp(14), 0, 0);
        nums.setBaselineAligned(false);
        LinearLayout down = u.col();
        LinearLayout dl = u.row();
        dl.addView(u.icon(R.drawable.ms_arrow_downward, 16, t.primary));
        TextView dlt = u.text("下載", M3Theme.LABEL_M, t.onSurfaceVariant);
        dlt.setPadding(dp(4), 0, 0, 0);
        dl.addView(dlt);
        down.addView(dl);
        rxText = tnum(u.text("0 B/s", M3Theme.HEADLINE_S, t.onSurface));
        rxText.setSingleLine(true);
        rxText.setPadding(0, dp(4), 0, 0);
        down.addView(rxText);
        nums.addView(down, u.lpWeight(1));
        LinearLayout up = u.col();
        LinearLayout ul = u.row();
        ul.addView(u.icon(R.drawable.ms_arrow_upward, 16, t.tertiary));
        TextView ult = u.text("上傳", M3Theme.LABEL_M, t.onSurfaceVariant);
        ult.setPadding(dp(4), 0, 0, 0);
        ul.addView(ult);
        up.addView(ul);
        txText = tnum(u.text("0 B/s", M3Theme.HEADLINE_S, t.onSurface));
        txText.setSingleLine(true);
        txText.setPadding(0, dp(4), 0, 0);
        up.addView(txText);
        nums.addView(up, u.lpWeight(1));
        c.addView(nums, u.lpMatchWrap());

        chart = new M3Widgets.DualChartView(this, t, 60, 32 * 1024);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(-1, dp(84));
        cp.topMargin = dp(14);
        c.addView(chart, cp);
        return c;
    }

    private View buildTrafficCard() {
        LinearLayout c = card();
        c.addView(cardHeader(R.drawable.ms_data_usage, "本次流量", null));
        sumTotal = tnum(u.text("0 B", M3Theme.HEADLINE_S, t.onSurface));
        sumTotal.setSingleLine(true);
        sumTotal.setPadding(0, dp(14), 0, 0);
        c.addView(sumTotal);
        trafficBar = new M3Widgets.SplitBar(this, t.tertiary, t.primary, t.surfaceContainerHighest);
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, dp(8));
        bp.topMargin = dp(12);
        c.addView(trafficBar, bp);
        upTotal = legend(c, "上傳", t.tertiary);
        downTotal = legend(c, "下載", t.primary);
        return c;
    }

    private TextView legend(LinearLayout parent, String title, int dotColor) {
        LinearLayout r = u.row();
        View dot = new View(this);
        dot.setBackground(u.shape(dotColor, 99));
        r.addView(dot, new LinearLayout.LayoutParams(dp(8), dp(8)));
        TextView l = u.text(title, M3Theme.BODY_S, t.onSurfaceVariant);
        l.setPadding(dp(6), 0, 0, 0);
        r.addView(l, u.lpWeight(1));
        TextView v = tnum(u.text("0 B", M3Theme.LABEL_M, t.onSurface));
        v.setSingleLine(true);
        r.addView(v);
        LinearLayout.LayoutParams p = u.lpMatchWrap();
        p.topMargin = dp(10);
        parent.addView(r, p);
        return v;
    }

    private View buildConnsCard() {
        LinearLayout c = card();
        c.setBackground(u.ripple(t.surfaceContainer, t.onSurface, 24));
        c.setClickable(true);
        c.setOnClickListener(v -> {
            tab = TAB_MORE;
            styleNav(true);
            openSub(SUB_CONNS);
        });
        c.addView(cardHeader(R.drawable.ms_hub, "活躍連線", u.icon(R.drawable.ms_chevron_right, 20, t.onSurfaceVariant)));
        activeConnsText = tnum(u.text("0", M3Theme.HEADLINE_S, t.onSurface));
        activeConnsText.setPadding(0, dp(14), 0, 0);
        c.addView(activeConnsText);
        connsDetail = tnum(u.text("代理 0 · 直連 0", M3Theme.BODY_S, t.onSurfaceVariant));
        connsDetail.setSingleLine(true);
        connsDetail.setPadding(0, dp(2), 0, 0);
        c.addView(connsDetail);
        connBars = new CapsuleBarView(this, pal, 10);
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, dp(26));
        bp.topMargin = dp(10);
        c.addView(connBars, bp);
        return c;
    }

    private View buildIpCard() {
        LinearLayout c = u.row();
        c.setBackground(u.shape(t.surfaceContainer, 24));
        c.setPadding(dp(16), dp(16), dp(8), dp(16));

        FrameLayout av = new FrameLayout(this);
        av.setBackground(u.shape(t.secondaryContainer, 99));
        ipFlag = u.text("", M3Theme.TITLE_L, t.onSecondaryContainer);
        ipFlag.setGravity(Gravity.CENTER);
        av.addView(ipFlag, new FrameLayout.LayoutParams(-1, -1));
        ipFlagIcon = new ImageView(this);
        ipFlagIcon.setImageResource(R.drawable.ms_travel_explore);
        u.tint(ipFlagIcon, t.onSecondaryContainer);
        av.addView(ipFlagIcon, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
        c.addView(av, new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout col = u.col();
        col.addView(u.text("出口 IP", M3Theme.LABEL_M, t.onSurfaceVariant));
        ipText = tnum(u.text("", M3Theme.TITLE_M, t.onSurface));
        ipText.setSingleLine(true);
        ipText.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        ipText.setPadding(0, dp(2), 0, 0);
        col.addView(ipText);
        ipSub = u.text("", M3Theme.BODY_S, t.onSurfaceVariant);
        ipSub.setSingleLine(true);
        ipSub.setEllipsize(TextUtils.TruncateAt.END);
        ipSub.setPadding(0, dp(2), 0, 0);
        col.addView(ipSub);
        LinearLayout.LayoutParams cp = u.lpWeight(1);
        cp.leftMargin = dp(16);
        c.addView(col, cp);

        FrameLayout eye = u.iconButton(R.drawable.ms_visibility, 0, "遮罩 IP", v -> {
            store.setIpMasked(!store.isIpMasked());
            renderIpCard();
            refreshSettingValues();
        });
        ipEyeIcon = (ImageView) eye.getTag();
        c.addView(eye);
        c.addView(u.iconButton(R.drawable.ms_refresh, 1, "重新檢測", v -> checkIp()));
        renderIpCard();
        return c;
    }

    private View buildDeviceCard() {
        LinearLayout c = card();
        c.addView(cardHeader(R.drawable.ms_memory, "核心記憶體", null));
        LinearLayout r = u.row();
        r.setPadding(0, dp(12), 0, 0);
        memText = tnum(u.text("—", M3Theme.TITLE_L, t.onSurface));
        r.addView(memText, new LinearLayout.LayoutParams(dp(110), -2));
        memChart = new SpeedChartView(this, t.success, 30, 24 * 1024 * 1024);
        r.addView(memChart, new LinearLayout.LayoutParams(0, dp(32), 1f));
        c.addView(r, u.lpMatchWrap());

        LinearLayout lan = u.row();
        lan.setMinimumHeight(dp(48));
        lan.setPadding(dp(12), 0, dp(4), 0);
        lan.setBackground(u.ripple(t.surfaceContainerHighest, t.onSurface, 16));
        lan.setClickable(true);
        lan.setOnClickListener(v -> copyLanEndpoint());
        lan.addView(u.icon(R.drawable.ms_lan, 20, t.onSurfaceVariant));
        lanIpText = tnum(u.text("", M3Theme.BODY_M, t.onSurface));
        lanIpText.setSingleLine(true);
        lanIpText.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        LinearLayout.LayoutParams lp = u.lpWeight(1);
        lp.leftMargin = dp(12);
        lan.addView(lanIpText, lp);
        lan.addView(u.icon(R.drawable.ms_content_copy, 18, t.onSurfaceVariant));
        lan.addView(u.space(10, 1));
        LinearLayout.LayoutParams lanp = u.lpMatchWrap();
        lanp.topMargin = dp(14);
        c.addView(lan, lanp);
        return c;
    }

    // ====================================================================== 2. Nodes

    private void buildNodesPage() {
        setTopBar("節點", false,
                action(R.drawable.ms_network_ping, "測試全部延遲", v -> testAllLatency()),
                action(R.drawable.ms_content_paste, "從剪貼簿貼上", v -> pasteClipboardUri()));

        List<NodeStore.Node> nodes = store.getNodes();
        if (!nodes.isEmpty()) {
            EditText[] out = new EditText[1];
            LinearLayout search = u.searchBar("搜尋節點名稱或伺服器", new TextWatcher() {
                @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
                @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
                @Override public void afterTextChanged(Editable s) {
                    nodeQuery = s.toString().trim().toLowerCase(Locale.ROOT);
                    renderNodes();
                }
            }, out);
            out[0].setText(nodeQuery);
            add(search, 4);

            LinearLayout chips = u.row();
            sortDefaultChip = u.chip("預設排序", !sortByLatency, v -> setSortByLatency(false));
            chips.addView(sortDefaultChip);
            chips.addView(u.space(8, 1));
            sortLatencyChip = u.chip("按延遲", sortByLatency, v -> setSortByLatency(true));
            chips.addView(sortLatencyChip);
            add(chips, 12);
        }

        nodeList = u.col();
        add(nodeList, 12);
        renderNodes();
        if (!autoTested && !nodes.isEmpty() && nodes.size() <= 40) {
            autoTested = true;
            ui.postDelayed(this::testAllLatency, 250);
        }
    }

    private void setSortByLatency(boolean v) {
        sortByLatency = v;
        if (sortDefaultChip != null) u.styleChip(sortDefaultChip, !v);
        if (sortLatencyChip != null) u.styleChip(sortLatencyChip, v);
        renderNodes();
    }

    private int latencyKey(NodeStore.Node n) {
        Integer ms = latency.get(n.id);
        if (ms == null || ms == -2) return Integer.MAX_VALUE - 1;
        if (ms < 0) return Integer.MAX_VALUE;
        return ms;
    }

    private void renderNodes() {
        if (nodeList == null) return;
        nodeList.removeAllViews();
        latencyViews.clear();
        List<NodeStore.Node> all = store.getNodes();
        NodeStore.Node sel = store.getSelectedNode();
        if (all.isEmpty()) {
            nodeList.addView(buildNodesEmpty(), u.lpMatchWrap());
            return;
        }
        List<NodeStore.Node> nodes = new ArrayList<>();
        for (NodeStore.Node n : all) {
            if (nodeQuery.isEmpty()
                    || n.name.toLowerCase(Locale.ROOT).contains(nodeQuery)
                    || n.server.toLowerCase(Locale.ROOT).contains(nodeQuery)) nodes.add(n);
        }
        if (sortByLatency) Collections.sort(nodes, (a, b) -> Integer.compare(latencyKey(a), latencyKey(b)));

        TextView count = u.text(nodeQuery.isEmpty() ? all.size() + " 個節點" : nodes.size() + " / " + all.size() + " 個節點",
                M3Theme.LABEL_L, t.onSurfaceVariant);
        count.setPadding(dp(16), dp(4), dp(16), dp(10));
        nodeList.addView(count);
        if (nodes.isEmpty()) {
            TextView none = u.text("沒有符合「" + nodeQuery + "」的節點", M3Theme.BODY_M, t.onSurfaceVariant);
            none.setGravity(Gravity.CENTER);
            none.setPadding(dp(16), dp(32), dp(16), dp(32));
            nodeList.addView(none, u.lpMatchWrap());
            return;
        }
        List<View> rows = new ArrayList<>();
        int selIdx = -1;
        for (int i = 0; i < nodes.size(); i++) {
            NodeStore.Node n = nodes.get(i);
            boolean active = sel != null && sel.id.equals(n.id);
            if (active) selIdx = i;
            rows.add(buildNodeRow(n, active));
        }
        LinearLayout group = u.groupOf(rows, t.surfaceContainer);
        if (selIdx >= 0) {
            View v = rows.get(selIdx);
            v.setBackground(u.groupBg(selIdx, rows.size(), t.secondaryContainer, true));
        }
        nodeList.addView(group, u.lpMatchWrap());
    }

    private View buildNodesEmpty() {
        LinearLayout c = u.col();
        c.setGravity(Gravity.CENTER_HORIZONTAL);
        c.setPadding(dp(24), dp(48), dp(24), dp(24));
        FrameLayout art = new FrameLayout(this);
        art.setBackground(u.shape(t.primaryContainer, 99));
        ImageView ic = new ImageView(this);
        ic.setImageResource(R.drawable.ms_travel_explore);
        u.tint(ic, t.onPrimaryContainer);
        art.addView(ic, new FrameLayout.LayoutParams(dp(56), dp(56), Gravity.CENTER));
        c.addView(art, new LinearLayout.LayoutParams(dp(112), dp(112)));
        TextView h = u.text("還沒有節點", M3Theme.HEADLINE_S, t.onSurface);
        h.setPadding(0, dp(24), 0, 0);
        c.addView(h);
        TextView b = u.text("複製 veil22:// 連結後點下方按鈕，或手動貼上。支援一次匯入多條。", M3Theme.BODY_M, t.onSurfaceVariant);
        b.setGravity(Gravity.CENTER);
        b.setPadding(0, dp(8), 0, dp(24));
        c.addView(b);
        c.addView(u.button("從剪貼簿貼上", R.drawable.ms_content_paste, Ui.BTN_FILLED, v -> pasteClipboardUri()));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-2, -2);
        p.topMargin = dp(8);
        c.addView(u.button("手動新增", R.drawable.ms_edit, Ui.BTN_TEXT, v -> MoreDialogs.showImportNode(this, "")), p);
        return c;
    }

    private LinearLayout buildNodeRow(final NodeStore.Node n, boolean active) {
        LinearLayout r = u.row();
        r.setMinimumHeight(dp(72));
        r.setPadding(dp(16), dp(12), dp(4), dp(12));

        FrameLayout av = new FrameLayout(this);
        av.setBackground(u.shape(active ? t.primary : t.surfaceContainerHighest, 99));
        if (active) {
            ImageView ck = new ImageView(this);
            ck.setImageResource(R.drawable.ms_check);
            u.tint(ck, t.onPrimary);
            av.addView(ck, new FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER));
        } else {
            String flag = n.regionFlag();
            String first = n.name.isEmpty() ? "?" : new String(Character.toChars(n.name.codePointAt(0))).toUpperCase(Locale.ROOT);
            String init = flag.isEmpty() ? first : flag;
            TextView f = u.text(init, flag.isEmpty() ? M3Theme.TITLE_M : M3Theme.TITLE_L, t.onSurfaceVariant);
            f.setGravity(Gravity.CENTER);
            av.addView(f, new FrameLayout.LayoutParams(-1, -1));
        }
        r.addView(av, new LinearLayout.LayoutParams(dp(40), dp(40)));

        int fg = active ? t.onSecondaryContainer : t.onSurface;
        int fgSub = active ? M3Theme.alpha(t.onSecondaryContainer, 0.75f) : t.onSurfaceVariant;
        LinearLayout col = u.col();
        TextView name = u.text(n.name, active ? M3Theme.TITLE_M : M3Theme.BODY_L, fg);
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        col.addView(name);
        TextView sv = tnum(u.text(n.server, M3Theme.BODY_M, fgSub));
        sv.setSingleLine(true);
        sv.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        sv.setPadding(0, dp(2), 0, 0);
        col.addView(sv);
        LinearLayout tags = u.row();
        tags.setPadding(0, dp(6), 0, 0);
        tags.addView(tag(n.shortModeLabel(), active));
        if (n.pq) {
            tags.addView(u.space(6, 1));
            tags.addView(tag("後量子", active));
        }
        if (!n.sni.isEmpty()) {
            tags.addView(u.space(6, 1));
            TextView s = tag(n.sni, active);
            s.setEllipsize(TextUtils.TruncateAt.END);
            s.setMaxWidth(dp(120));
            tags.addView(s);
        }
        col.addView(tags);
        LinearLayout.LayoutParams cp = u.lpWeight(1);
        cp.leftMargin = dp(16);
        r.addView(col, cp);

        TextView lat = tnum(u.text("", M3Theme.LABEL_L, t.onSurfaceVariant));
        lat.setSingleLine(true);
        lat.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        lat.setMinWidth(dp(52));
        r.addView(lat);
        latencyViews.put(n.id, lat);
        styleLatency(lat, latency.get(n.id));

        FrameLayout more = u.iconButton(R.drawable.ms_more_vert, 0, "節點操作",
                v -> MoreDialogs.showNodeActions(this, n));
        if (active) u.tint((ImageView) more.getTag(), t.onSecondaryContainer);
        r.addView(more);

        r.setClickable(true);
        r.setFocusable(true);
        r.setOnClickListener(v -> selectNode(n, active));
        r.setOnLongClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            MoreDialogs.showNodeActions(this, n);
            return true;
        });
        return r;
    }

    private TextView tag(String s, boolean onSecondary) {
        TextView tv = u.text(s, M3Theme.LABEL_S, onSecondary ? t.onSecondaryContainer : t.onSurfaceVariant);
        tv.setSingleLine(true);
        tv.setPadding(dp(6), dp(2), dp(6), dp(2));
        tv.setBackground(u.shape(Color.TRANSPARENT, 6,
                onSecondary ? M3Theme.alpha(t.onSecondaryContainer, 0.35f) : t.outlineVariant, 1));
        return tv;
    }

    private void styleLatency(TextView tv, Integer ms) {
        if (tv == null) return;
        if (ms == null) {
            tv.setText("—");
            tv.setTextColor(t.onSurfaceVariant);
        } else if (ms == -2) {
            tv.setText("···");
            tv.setTextColor(t.onSurfaceVariant);
        } else if (ms < 0) {
            tv.setText("逾時");
            tv.setTextColor(t.error);
        } else {
            tv.setText(ms + " ms");
            tv.setTextColor(t.latencyColor(ms));
        }
    }

    private void testAllLatency() {
        List<NodeStore.Node> nodes = store.getNodes();
        if (nodes.isEmpty()) {
            toast("沒有可測試的節點");
            return;
        }
        final int gen = pingGen.incrementAndGet();
        final int total = nodes.size();
        final int[] done = {0};
        for (NodeStore.Node n : nodes) {
            latency.put(n.id, -2);
            styleLatency(latencyViews.get(n.id), -2);
        }
        for (final NodeStore.Node n : nodes) {
            final String host = n.hostOnly();
            final int port = n.portOnly();
            if (pingPool.isShutdown()) return;
            pingPool.execute(() -> {
                if (pingGen.get() != gen) return;
                int best = -1;
                try {
                    InetAddress addr = InetAddress.getByName(host);
                    for (int k = 0; k < 2; k++) { // best of two TCP handshakes (excluding DNS)
                        if (pingGen.get() != gen) return;
                        int ms = tcpPing(addr, port);
                        if (ms < 0) break; // avoid doubling timeout wait on unreachable host
                        if (best < 0 || ms < best) best = ms;
                    }
                } catch (Exception ignored) {
                }
                final int res = best;
                ui.post(() -> {
                    if (pingGen.get() != gen) return;
                    latency.put(n.id, res);
                    styleLatency(latencyViews.get(n.id), res);
                    if (++done[0] == total) {
                        if (sortByLatency) renderNodes();
                        if (tab == TAB_NODES && sub == SUB_NONE) toast("延遲測試完成（TCP 握手）");
                    }
                });
            });
        }
    }

    private static int tcpPing(InetAddress addr, int port) {
        long t0 = System.nanoTime();
        try (Socket s = new Socket()) {
            s.setTcpNoDelay(true);
            s.connect(new InetSocketAddress(addr, port), 3000);
            return (int) Math.max(1, (System.nanoTime() - t0) / 1_000_000L);
        } catch (Exception e) {
            return -1;
        }
    }

    private void selectNode(NodeStore.Node n, boolean active) {
        if (active) return;
        store.setSelectedId(n.id);
        renderNodes();
        if (VeilVpnService.running) {
            toast("切換至 " + n.name);
            stopTunnel();
            ui.postDelayed(this::startTunnel, 320);
        } else {
            refreshState();
        }
    }

    private void pasteClipboardUri() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null
                && cm.getPrimaryClip().getItemCount() > 0) {
            CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            if (cs != null && cs.toString().toLowerCase(Locale.ROOT).contains("veil22://")) {
                List<NodeStore.Node> added = store.addBatchUris(cs.toString(), null);
                if (!added.isEmpty()) {
                    toast(added.size() == 1 ? "已匯入：" + added.get(0).name : "已匯入 " + added.size() + " 個節點");
                    if (tab != TAB_NODES) switchTab(TAB_NODES);
                    else buildPage(false);
                    return;
                }
            }
        }
        toast("剪貼簿沒有 veil22:// 連結");
        MoreDialogs.showImportNode(this, "");
    }

    // ====================================================================== 3. Rules

    private void buildRulesPage() {
        setTopBar("分流", false,
                action(R.drawable.ms_filter_list, "自訂規則", v -> MoreDialogs.showCustomRulesDialog(this)));

        LinearLayout mode = card();
        mode.addView(cardHeader(R.drawable.ms_alt_route, "路由模式", null));
        routeSegRules = u.new Segmented(ROUTE_LABELS, idx -> switchRouteMode(ROUTE_KEYS[idx]));
        routeSegRules.setSelected(routeIndex());
        LinearLayout.LayoutParams sp = u.lpMatchWrap();
        sp.topMargin = dp(16);
        mode.addView(routeSegRules.view, sp);
        routeDesc = u.text(ROUTE_DESC[routeIndex()], M3Theme.BODY_M, t.onSurfaceVariant);
        routeDesc.setPadding(dp(4), dp(12), dp(4), 0);
        mode.addView(routeDesc);
        add(mode, 4);

        LinearLayout stats = u.row();
        stats.setBaselineAligned(false);
        statIpv4 = statTile(stats, "大陸 IPv4 段", 0);
        statDomain = statTile(stats, "直連域名", 8);
        statCustom = statTile(stats, "自訂規則", 8);
        add(stats, 12);
        statsHint = u.text("", M3Theme.BODY_S, t.onSurfaceVariant);
        statsHint.setPadding(dp(16), dp(8), dp(16), 0);
        add(statsHint, 0);

        add(u.sectionHeader("快捷規則 · 即時生效"), 4);
        String[][] toggles = {
                {"Apple 大陸直連", "App Store · iCloud 中國 CDN"},
                {"Microsoft 大陸直連", "Windows Update · Office CDN"},
                {"遊戲與下載直連", "Steam CN · Blizzard · NVIDIA"},
                {"Synology 直連", "QuickConnect · NAS"},
                {"攔截 QUIC（UDP 443）", "迫使瀏覽器改用 TCP，避開 UDP 限速"},
                {"廣告與追蹤攔截", "常見廣告域直接拒絕"},
                {"繞過區網與私有位址", "10/8 · 172.16/12 · 192.168/16"},
        };
        int[] icons = {R.drawable.ms_devices, R.drawable.ms_apps, R.drawable.ms_rocket_launch, R.drawable.ms_dns,
                R.drawable.ms_block, R.drawable.ms_shield, R.drawable.ms_router};
        boolean[] vals = {
                store.isAppleCnDirect(), store.isMicrosoftCnDirect(), store.isGamesCnDirect(),
                store.isSynologyDirect(), store.isBlockQuic(), store.isAdBlock(), store.isBypassPrivate(),
        };
        List<View> rows = new ArrayList<>();
        for (int i = 0; i < toggles.length; i++) {
            final int idx = i;
            Switch sw = nativeSwitch(vals[i]);
            sw.setOnCheckedChangeListener((b, checked) -> {
                if (!suppressSwitch) applyRuleOption(idx, checked);
            });
            rows.add(switchItem(icons[i], toggles[i][0], toggles[i][1], sw));
        }
        page.addView(u.groupOf(rows, t.surfaceContainer), u.lpMatchWrap());

        add(u.sectionHeader("命中測試"), 4);
        LinearLayout test = card();
        ruleTestInput = u.field("域名或 IP，例如 chatgpt.com", "", false);
        ruleTestInput.setSingleLine(true);
        ruleTestInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        ruleTestInput.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_GO);
        ruleTestInput.setOnEditorActionListener((v, a, ev) -> {
            runRuleTest();
            return true;
        });
        test.addView(ruleTestInput, u.lpMatchWrap());
        LinearLayout tr = u.row();
        Ui.Segmented proto = u.new Segmented(new String[]{"TCP", "UDP"}, idx -> ruleTestUdp = idx == 1);
        proto.setSelected(ruleTestUdp ? 1 : 0);
        tr.addView(proto.view, new LinearLayout.LayoutParams(dp(176), -2));
        tr.addView(u.flex());
        tr.addView(u.button("測試", R.drawable.ms_search, Ui.BTN_FILLED, v -> runRuleTest()));
        LinearLayout.LayoutParams trp = u.lpMatchWrap();
        trp.topMargin = dp(12);
        test.addView(tr, trp);
        ruleResult = u.col();
        ruleResult.setPadding(dp(16), dp(14), dp(16), dp(14));
        ruleResult.setBackground(u.shape(t.surfaceContainerHighest, 16));
        LinearLayout rr = u.row();
        ruleResultPill = u.pill("", t.onSurface, t.surface);
        rr.addView(ruleResultPill);
        ruleResultTarget = tnum(u.text("", M3Theme.TITLE_S, t.onSurface));
        ruleResultTarget.setSingleLine(true);
        ruleResultTarget.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        LinearLayout.LayoutParams rtp = u.lpWeight(1);
        rtp.leftMargin = dp(10);
        rr.addView(ruleResultTarget, rtp);
        ruleResult.addView(rr);
        ruleResultRule = u.text("", M3Theme.BODY_S, t.onSurfaceVariant);
        ruleResultRule.setPadding(0, dp(8), 0, 0);
        ruleResult.addView(ruleResultRule);
        ruleResult.setVisibility(View.GONE);
        LinearLayout.LayoutParams rp = u.lpMatchWrap();
        rp.topMargin = dp(14);
        test.addView(ruleResult, rp);
        page.addView(test, u.lpMatchWrap());

        add(u.sectionHeader("進階"), 4);
        List<View> adv = new ArrayList<>();
        customRulesItem = navItem(R.drawable.ms_filter_list, "自訂規則", "", v -> MoreDialogs.showCustomRulesDialog(this));
        adv.add(customRulesItem);
        dnsItem = navItem(R.drawable.ms_dns, "直連 DNS", "", v -> MoreDialogs.showDirectDnsDialog(this));
        adv.add(dnsItem);
        page.addView(u.groupOf(adv, t.surfaceContainer), u.lpMatchWrap());

        refreshRulesTexts();
    }

    private TextView statTile(LinearLayout parent, String label, int leftDp) {
        LinearLayout c = u.card(t.surfaceContainer, 20, 16);
        TextView v = tnum(u.text("—", M3Theme.TITLE_L, t.onSurface));
        v.setSingleLine(true);
        c.addView(v);
        TextView l = u.text(label, M3Theme.BODY_S, t.onSurfaceVariant);
        l.setSingleLine(true);
        l.setPadding(0, dp(4), 0, 0);
        c.addView(l);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, -2, 1f);
        p.leftMargin = dp(leftDp);
        parent.addView(c, p);
        return v;
    }

    private void refreshRulesTexts() {
        int n = store.getCustomRuleCount();
        setSupporting(customRulesItem, n == 0 ? "支援 DOMAIN / SUFFIX / KEYWORD / IP-CIDR，可貼 YAML"
                : n + " 條，優先於內建規則表");
        setSupporting(dnsItem, store.getDirectDnsText());
        if (statIpv4 != null) {
            boolean live = hasStatus && lastStatus != null;
            statIpv4.setText(live ? String.valueOf(lastStatus.optInt("cn_ipv4_ranges", 0)) : "—");
            statDomain.setText(live ? String.valueOf(lastStatus.optInt("cn_domain_count", 0)) : "—");
            statCustom.setText(live ? String.valueOf(lastStatus.optInt("custom_rule_count", 0)) : String.valueOf(n));
            statsHint.setText(live ? "另含大陸 IPv6 " + lastStatus.optInt("cn_ipv6_ranges", 0) + " 段 · "
                    + NodeStore.routeModeLong(store.getRouteMode()) : "連線後顯示即時規則表統計");
        }
        if (routeDesc != null) routeDesc.setText(ROUTE_DESC[routeIndex()]);
    }

    private void applyRuleOption(int idx, boolean v) {
        switch (idx) {
            case 0: store.setAppleCnDirect(v); break;
            case 1: store.setMicrosoftCnDirect(v); break;
            case 2: store.setGamesCnDirect(v); break;
            case 3: store.setSynologyDirect(v); break;
            case 4: store.setBlockQuic(v); break;
            case 5: store.setAdBlock(v); break;
            default: store.setBypassPrivate(v); break;
        }
        applyRulesHot();
    }

    private void runRuleTest() {
        if (ruleTestInput == null) return;
        final String target = ruleTestInput.getText().toString().trim();
        if (target.isEmpty()) {
            toast("請輸入域名或 IP");
            return;
        }
        if (!VeilVpnService.running || VeilVpnService.statsPort <= 0) {
            toast("請先連線再測試");
            return;
        }
        final boolean udp = ruleTestUdp;
        ruleResult.setVisibility(View.VISIBLE);
        u.stylePill(ruleResultPill, "測試中", t.onSurfaceVariant, t.surface);
        ruleResultTarget.setText(target);
        ruleResultRule.setText("");
        runAction(() -> {
            try {
                String q = "/rules/test?target=" + URLEncoder.encode(target, "UTF-8")
                        + "&proto=" + (udp ? "udp" : "tcp");
                JSONObject o = api("GET", q, null);
                final String action = o.optString("action", "proxy");
                final String rule = o.optString("rule", "");
                final String resolved = o.optString("target", target);
                final String mode = o.optString("mode", store.getRouteMode());
                ui.post(() -> {
                    if (ruleResult == null) return;
                    if ("direct".equals(action)) u.stylePill(ruleResultPill, "直連", t.onSuccessContainer, t.successContainer);
                    else if ("reject".equals(action)) u.stylePill(ruleResultPill, "攔截", t.onErrorContainer, t.errorContainer);
                    else u.stylePill(ruleResultPill, "代理", t.onPrimaryContainer, t.primaryContainer);
                    ruleResultTarget.setText(resolved);
                    ruleResultRule.setText("命中 " + (rule.isEmpty() ? "預設" : rule) + " · " + (udp ? "UDP" : "TCP")
                            + " · 模式 " + NodeStore.routeModeShort(mode));
                });
            } catch (Exception e) {
                ui.post(() -> {
                    if (ruleResult == null) return;
                    u.stylePill(ruleResultPill, "失敗", t.onErrorContainer, t.errorContainer);
                    ruleResultRule.setText(String.valueOf(e.getMessage()));
                });
            }
        });
    }

    // ====================================================================== 4. Settings

    private void buildSettingsPage() {
        setTopBar("設定", false);

        // app identity card
        LinearLayout id = u.row();
        id.setPadding(dp(16), dp(16), dp(16), dp(16));
        id.setBackground(u.shape(t.surfaceContainer, 28));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher_round);
        logo.setBackground(u.shape(Color.WHITE, 28));
        logo.setClipToOutline(true);
        logo.setForeground(u.shape(Color.TRANSPARENT, 28, t.outlineVariant, 1));
        id.addView(logo, new LinearLayout.LayoutParams(dp(56), dp(56)));
        LinearLayout idc = u.col();
        idc.addView(u.text("Veil22", M3Theme.TITLE_L, t.onSurface));
        TextView idv = u.text("版本 " + appVersion() + " · X25519 + ML-KEM-768", M3Theme.BODY_M, t.onSurfaceVariant);
        idv.setPadding(0, dp(2), 0, 0);
        idc.addView(idv);
        LinearLayout.LayoutParams idp = u.lpWeight(1);
        idp.leftMargin = dp(16);
        id.addView(idc, idp);
        add(id, 4);

        add(u.sectionHeader("連線"), 4);
        List<View> conn = new ArrayList<>();
        connModeItem = valueItem(R.drawable.ms_vpn_key, "連線方式", "", v -> singleChoice("連線方式",
                new String[]{"VPN（全局 TUN）", "本地代理（SOCKS5 / HTTP）"}, store.isVpnMode() ? 0 : 1, idx -> {
                    boolean vpn = idx == 0;
                    store.setVpnMode(vpn);
                    if (VeilVpnService.running && VeilVpnService.activeVpnMode != vpn) toast("已切換，重連後生效");
                    refreshSettingValues();
                }));
        conn.add(connModeItem);
        perAppItem = valueItem(R.drawable.ms_apps, "分應用代理", "", v -> MoreDialogs.showPerAppPicker(this));
        conn.add(perAppItem);
        poolItem = valueItem(R.drawable.ms_layers, "並發外層連線", "", v -> {
            int[] opts = {1, 2, 4, 8};
            singleChoice("並發外層連線", new String[]{"1 條", "2 條（預設）", "4 條", "8 條"}, indexOf(opts, store.getPoolConns()), idx -> {
                store.setPoolConns(opts[idx]);
                toast("並發 " + opts[idx] + " 條，重連後生效");
                refreshSettingValues();
            });
        });
        conn.add(poolItem);
        winItem = valueItem(R.drawable.ms_tune, "單流窗口", "", v -> {
            int[] opts = {4, 8, 16};
            singleChoice("單流窗口", new String[]{"4 MB", "8 MB（預設）", "16 MB"}, indexOf(opts, store.getStreamWinMB()), idx -> {
                store.setStreamWinMB(opts[idx]);
                toast("單流窗口 " + opts[idx] + " MB，重連後生效");
                refreshSettingValues();
            });
        });
        conn.add(winItem);
        page.addView(u.groupOf(conn, t.surfaceContainer), u.lpMatchWrap());

        add(u.sectionHeader("網絡"), 4);
        List<View> net = new ArrayList<>();
        portItem = valueItem(R.drawable.ms_router, "本地埠號", "", v -> MoreDialogs.showPortDialog(this));
        net.add(portItem);
        lanSwitch = nativeSwitch(store.isAllowLan());
        lanSwitch.setOnCheckedChangeListener((b, checked) -> {
            if (suppressSwitch) return;
            store.setAllowLan(checked);
            styleModeChips();
            toast(checked ? "已開啟區網共享（重連生效）" : "已關閉區網共享");
        });
        net.add(switchItem(R.drawable.ms_lan, "允許區網連線", "同一 Wi-Fi 的裝置可經本機上網", lanSwitch));
        page.addView(u.groupOf(net, t.surfaceContainer), u.lpMatchWrap());

        add(u.sectionHeader("外觀與隱私"), 4);
        List<View> look = new ArrayList<>();
        themeItem = valueItem(R.drawable.ms_dark_mode, "主題", "", v -> {
            String[] keys = {"system", "light", "dark"};
            singleChoice("主題", new String[]{"跟隨系統", "淺色", "深色"}, indexOf(keys, store.getThemeMode()), idx -> {
                store.setThemeMode(keys[idx]);
                recreate();
            });
        });
        look.add(themeItem);
        Switch dyn = nativeSwitch(store.isDynamicColor() && M3Theme.dynamicSupported());
        dyn.setEnabled(M3Theme.dynamicSupported());
        dyn.setOnCheckedChangeListener((b, checked) -> {
            if (suppressSwitch) return;
            store.setDynamicColor(checked);
            ui.postDelayed(this::recreate, 180);
        });
        LinearLayout dynRow = switchItem(R.drawable.ms_palette, "動態色彩",
                M3Theme.dynamicSupported() ? "跟隨桌布配色（Material You）" : "需要 Android 12 或以上", dyn);
        if (!M3Theme.dynamicSupported()) dynRow.setClickable(false);
        look.add(dynRow);
        maskSwitch = nativeSwitch(store.isIpMasked());
        maskSwitch.setOnCheckedChangeListener((b, checked) -> {
            if (suppressSwitch) return;
            store.setIpMasked(checked);
        });
        look.add(switchItem(R.drawable.ms_visibility_off, "遮罩出口 IP", "首頁只顯示 IP 頭尾兩段", maskSwitch));
        page.addView(u.groupOf(look, t.surfaceContainer), u.lpMatchWrap());

        add(u.sectionHeader("診斷"), 4);
        List<View> diag = new ArrayList<>();
        diag.add(navItem(R.drawable.ms_history, "連線記錄", "最近 30 條路由決策", v -> openSub(SUB_CONNS)));
        diag.add(navItem(R.drawable.ms_terminal, "執行日誌", "核心輸出，可複製回報問題", v -> openSub(SUB_LOGS)));
        page.addView(u.groupOf(diag, t.surfaceContainer), u.lpMatchWrap());

        add(u.sectionHeader("配置"), 4);
        List<View> data = new ArrayList<>();
        data.add(valueItem(R.drawable.ms_upload, "匯出配置", "複製到剪貼簿，與 macOS 版互通", v -> MoreDialogs.exportBackup(this)));
        data.add(valueItem(R.drawable.ms_download, "匯入配置", "從備份 JSON 還原節點與設定", v -> MoreDialogs.showBackupImport(this)));
        data.add(valueItem(R.drawable.ms_share, "複製 Bettbox YAML", "把本機代理接入 Clash 系客戶端", v -> copyYaml()));
        page.addView(u.groupOf(data, t.surfaceContainer), u.lpMatchWrap());

        TextView foot = u.text("提示：在系統快速設定加入「Veil22」圖塊，可一鍵開關。", M3Theme.BODY_S, t.onSurfaceVariant);
        foot.setGravity(Gravity.CENTER);
        foot.setPadding(dp(16), dp(20), dp(16), dp(8));
        add(foot, 0);

        refreshSettingValues();
    }

    private static int indexOf(int[] a, int v) {
        for (int i = 0; i < a.length; i++) if (a[i] == v) return i;
        return 0;
    }

    private static int indexOf(String[] a, String v) {
        for (int i = 0; i < a.length; i++) if (a[i].equals(v)) return i;
        return 0;
    }

    private String appVersion() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "?";
        }
    }

    private void refreshSettingValues() {
        setSupporting(connModeItem, store.isVpnMode() ? "VPN（全局 TUN）" : "本地代理 127.0.0.1:" + store.getListenPort());
        setSupporting(poolItem, store.getPoolConns() + " 條 · 遇到單流限速時加大");
        setSupporting(winItem, store.getStreamWinMB() + " MB · 高延遲鏈路可加大");
        setSupporting(portItem, store.getListenPort() + " · SOCKS5 + HTTP 混合監聽");
        if (perAppItem != null) {
            String m = store.getPerAppMode();
            int n = store.getPerAppPackages().size();
            setSupporting(perAppItem, "off".equals(m) ? "關閉 · 所有 App 經 VPN"
                    : "bypass".equals(m) ? "繞過 " + n + " 個 App" : "只代理 " + n + " 個 App");
        }
        if (themeItem != null) {
            String tm = store.getThemeMode();
            setSupporting(themeItem, "light".equals(tm) ? "淺色" : "dark".equals(tm) ? "深色" : "跟隨系統");
        }
        if (lanIpText != null) lanIpText.setText(lanIpDisplay());
        styleModeChips();
        if (!suppressSwitch) {
            suppressSwitch = true;
            if (lanSwitch != null) lanSwitch.setChecked(store.isAllowLan());
            if (maskSwitch != null) maskSwitch.setChecked(store.isIpMasked());
            suppressSwitch = false;
        }
        refreshRulesTexts();
    }

    // ====================================================================== sub pages

    private void buildConnsPage() {
        setTopBar("連線記錄", true,
                action(R.drawable.ms_delete_sweep, "清空", v -> clearConnections()));
        connCountsRow = u.row();
        add(connCountsRow, 4);
        connList = u.col();
        add(connList, 12);
        if (!lastConnJson.isEmpty()) {
            try {
                String js = lastConnJson;
                lastConnJson = "";
                renderConnections(new JSONObject(js));
            } catch (Exception ignored) {
            }
        } else {
            connList.addView(hint(VeilVpnService.running ? "讀取中…" : "連線後顯示最近 30 條路由決策"));
        }
    }

    private void buildLogsPage() {
        setTopBar("執行日誌", true,
                action(R.drawable.ms_content_copy, "複製", v -> copyLogs()),
                action(R.drawable.ms_delete, "清空", v -> clearLogs()));
        logText = u.mono("", 12, t.onSurface);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(dp(3), 1f);
        logText.setPadding(dp(16), dp(16), dp(16), dp(16));
        logText.setBackground(u.shape(t.surfaceContainer, 20));
        lastLogText = "";
        add(logText, 4);
        renderLogs();
    }

    private TextView hint(String s) {
        TextView tv = u.text(s, M3Theme.BODY_M, t.onSurfaceVariant);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(16), dp(40), dp(16), dp(40));
        return tv;
    }

    // ====================================================================== state & polling

    private void refreshState() {
        boolean on = VeilVpnService.running;
        String err = VeilVpnService.lastError;
        boolean hasErr = err != null && !err.isEmpty() && !on;
        boolean connecting = !on && !hasErr
                && (VeilVpnService.starting || System.currentTimeMillis() < optimisticStartUntil);
        if (on) optimisticStartUntil = 0;
        NodeStore.Node sel = store.getSelectedNode();

        if (!on) {
            hasStatus = false;
            lastStatus = null;
            if (ipInfo != null || ipError != null) {
                ipInfo = null;
                ipError = null;
                renderIpCard();
            }
        }

        int look = on ? 2 : connecting ? 1 : hasErr ? 3 : 0;
        if (orb != null) {
            orb.setState(look == 2 ? M3Widgets.ORB_CONNECTED : look == 1 ? M3Widgets.ORB_STARTING
                    : look == 3 ? M3Widgets.ORB_ERROR : M3Widgets.ORB_IDLE);
        }
        styleHero(look);
        if (heroTitle != null) {
            String s;
            if (on) s = hasStatus ? formatUptime(lastUptime) : "00:00";
            else if (connecting) s = "連線中";
            else if (sel == null) s = "新增節點";
            else if (hasErr) s = "連線失敗";
            else s = "點擊連線";
            heroTitle.setText(s);
            heroTitle.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, on ? 40 : 26);
        }
        if (heroSub != null) {
            if (sel == null) heroSub.setText("貼上 veil22:// 連結即可開始");
            else if (on) heroSub.setText(NodeStore.routeModeLong(store.getRouteMode()) + " · "
                    + (VeilVpnService.activeVpnMode ? "VPN" : "本地代理 :" + store.getListenPort()));
            else heroSub.setText(sel.server + " · " + sel.shortModeLabel() + (sel.pq ? " · PQ" : ""));
        }
        if (heroNodeText != null) {
            heroNodeText.setText(sel == null ? "前往節點頁"
                    : (sel.regionFlag().isEmpty() ? "" : sel.regionFlag() + "  ") + sel.name);
        }
        if (errorBanner != null) {
            if (hasErr) {
                errorText.setText(err);
                errorBanner.setVisibility(View.VISIBLE);
            } else {
                errorBanner.setVisibility(View.GONE);
            }
        }
        styleModeChips();
        if (ipText != null && !checkingIP && !on) renderIpCard();
        if (lanIpText != null) lanIpText.setText(lanIpDisplay());

        if (!on) {
            if (!idleChartsZeroed) {
                idleChartsZeroed = true;
                if (chart != null) chart.push(0, 0);
                if (connBars != null) connBars.push(0);
                if (memChart != null) memChart.push(0);
                if (pingPill != null) {
                    u.stylePill(pingPill, "測延遲", t.onSecondaryContainer, t.secondaryContainer);
                }
            }
            return;
        }
        idleChartsZeroed = false;

        pollTick++;
        final boolean wantLogs = sub == SUB_LOGS;
        final boolean wantConns = sub == SUB_CONNS && (pollTick % 2 == 0 || lastConnJson.isEmpty());
        if (pollExec.isShutdown() || !pollInFlight.compareAndSet(false, true)) return;
        pollExec.execute(() -> {
            try {
                JSONObject o = api("GET", wantLogs ? "/status?logs=1" : "/status", null);
                if (wantLogs) latestLogs = o.optJSONArray("logs");
                ui.post(() -> applyStatus(o));
                if (wantConns) {
                    final JSONObject c = api("GET", "/connections", null);
                    ui.post(() -> {
                        if (sub == SUB_CONNS && connList != null) renderConnections(c);
                    });
                }
            } catch (Exception ignored) {
            } finally {
                pollInFlight.set(false);
            }
        });
    }

    private void applyStatus(JSONObject o) {
        if (!VeilVpnService.running) return;
        boolean first = !hasStatus;
        hasStatus = true;
        lastStatus = o;
        lastUptime = o.optLong("uptime_sec", 0);
        long ping = o.optLong("ping_ms", 0);
        if (ping > 0) lastPingMs = ping;
        final double rx = o.optDouble("rx_rate_bps", 0);
        final double tx = o.optDouble("tx_rate_bps", 0);
        final long txB = o.optLong("tx_bytes", 0);
        final long rxB = o.optLong("rx_bytes", 0);
        final long active = o.optLong("active_conns", 0);
        final long mem = o.optLong("mem_bytes", 0);

        if (heroTitle != null) heroTitle.setText(formatUptime(lastUptime));
        if (rxText != null) rxText.setText(formatRate(rx));
        if (txText != null) txText.setText(formatRate(tx));
        if (chart != null) chart.push(rx, tx);
        if (trafficBar != null) trafficBar.set(txB, rxB);
        if (upTotal != null) upTotal.setText(formatBytes(txB));
        if (downTotal != null) downTotal.setText(formatBytes(rxB));
        if (sumTotal != null) sumTotal.setText(formatBytes((double) txB + (double) rxB));
        if (pingPill != null && !pinging && lastPingMs > 0) stylePing(pingPill, (int) lastPingMs);
        if (activeConnsText != null) activeConnsText.setText(String.valueOf(active));
        if (connsDetail != null) {
            connsDetail.setText("代理 " + o.optLong("proxy_conns", 0) + " · 直連 " + o.optLong("direct_conns", 0));
        }
        if (connBars != null) connBars.push(active);
        if (memText != null) memText.setText(formatBytes(mem));
        if (memChart != null) memChart.push(mem);
        if (statIpv4 != null) refreshRulesTexts();
        if (sub == SUB_LOGS) renderLogs();
        if (first && ipText != null && ipInfo == null && !checkingIP) checkIp();
    }

    /** Proxied URL-test delay (full TLS round trip through the chain): looser bands than raw TCP. */
    private void stylePing(TextView p, int ms) {
        if (ms <= 0) {
            u.stylePill(p, "逾時", t.onErrorContainer, t.errorContainer);
        } else if (ms < 1000) {
            u.stylePill(p, ms + " ms", t.onSuccessContainer, t.successContainer);
        } else if (ms < 2000) {
            u.stylePill(p, ms + " ms", t.onWarnContainer, t.warnContainer);
        } else {
            u.stylePill(p, ms + " ms", t.onErrorContainer, t.errorContainer);
        }
    }

    private void renderIpCard() {
        if (ipText == null) return;
        boolean masked = store.isIpMasked();
        if (ipEyeIcon != null) ipEyeIcon.setImageResource(masked ? R.drawable.ms_visibility_off : R.drawable.ms_visibility);
        boolean on = VeilVpnService.running;
        boolean hasFlag = false;
        if (checkingIP) {
            ipText.setText("檢測中…");
            ipText.setTextColor(t.onSurfaceVariant);
            ipSub.setText("經由目前代理查詢出口位置");
        } else if (ipInfo != null && ipInfo.optBoolean("ok", false)) {
            String ip = ipInfo.optString("ip", "");
            ipText.setText(masked ? NodeStore.maskIp(ip) : ip);
            ipText.setTextColor(t.onSurface);
            String flag = NodeStore.countryCodeToFlag(ipInfo.optString("country_code", ""));
            ipFlag.setText(flag);
            hasFlag = !flag.isEmpty();
            String loc = joinNonEmpty(ipInfo.optString("country", ""), ipInfo.optString("city", ""));
            ipSub.setText(joinNonEmpty(loc, ipInfo.optString("org", "")));
        } else if (ipError != null) {
            ipText.setText("檢測失敗");
            ipText.setTextColor(t.error);
            ipSub.setText(ipError);
        } else {
            ipText.setText(on ? "點擊右側重新整理" : "尚未連線");
            ipText.setTextColor(on ? t.onSurface : t.onSurfaceVariant);
            ipSub.setText(on ? "經由目前代理查詢 IP 與地區" : "連線後自動檢測出口位置");
        }
        ipFlag.setVisibility(hasFlag ? View.VISIBLE : View.GONE);
        if (ipFlagIcon != null) ipFlagIcon.setVisibility(hasFlag ? View.GONE : View.VISIBLE);
    }

    private static String joinNonEmpty(String a, String b) {
        if (a == null || a.isEmpty()) return b == null ? "" : b;
        if (b == null || b.isEmpty()) return a;
        return a + " · " + b;
    }

    private void checkIp() {
        if (!VeilVpnService.running || VeilVpnService.statsPort <= 0) {
            toast("請先連線");
            return;
        }
        if (checkingIP) return;
        checkingIP = true;
        ipError = null;
        renderIpCard();
        runAction(() -> {
            try {
                JSONObject o = api("GET", "/check-ip", null);
                ui.post(() -> {
                    checkingIP = false;
                    if (o.optBoolean("ok", false)) ipInfo = o;
                    else ipError = o.optString("error", "逾時或網絡不可達");
                    renderIpCard();
                });
            } catch (Exception e) {
                ui.post(() -> {
                    checkingIP = false;
                    ipError = "逾時或網絡不可達";
                    renderIpCard();
                });
            }
        });
    }

    private void triggerPing() {
        if (!VeilVpnService.running || VeilVpnService.statsPort <= 0) {
            toast("連線後可測量經代理的延遲");
            return;
        }
        if (pinging) return;
        pinging = true;
        if (pingPill != null) u.stylePill(pingPill, "測量中", t.onSurfaceVariant, t.surfaceContainerHighest);
        runAction(() -> {
            try {
                JSONObject o = api("POST", "/ping", null);
                final long ms = o.optLong("ping_ms", 0);
                ui.post(() -> {
                    pinging = false;
                    lastPingMs = ms;
                    if (pingPill == null) return;
                    stylePing(pingPill, (int) ms);
                });
            } catch (Exception e) {
                ui.post(() -> {
                    pinging = false;
                    if (pingPill != null) u.stylePill(pingPill, "逾時", t.onErrorContainer, t.errorContainer);
                });
            }
        });
    }

    private void renderConnections(JSONObject o) {
        if (connList == null) return;
        String js = o.toString();
        if (js.equals(lastConnJson)) return;
        lastConnJson = js;
        if (connCountsRow != null) {
            connCountsRow.removeAllViews();
            connCountsRow.addView(u.pill("代理 " + o.optLong("proxy_conns", 0), t.onPrimaryContainer, t.primaryContainer));
            connCountsRow.addView(u.space(8, 1));
            connCountsRow.addView(u.pill("直連 " + o.optLong("direct_conns", 0), t.onSuccessContainer, t.successContainer));
            connCountsRow.addView(u.space(8, 1));
            connCountsRow.addView(u.pill("攔截 " + o.optLong("reject_conns", 0), t.onErrorContainer, t.errorContainer));
            connCountsRow.addView(u.flex());
            connCountsRow.addView(tnum(u.text("TCP " + o.optLong("tcp_conns", 0) + " · UDP " + o.optLong("udp_conns", 0),
                    M3Theme.LABEL_M, t.onSurfaceVariant)));
        }
        connList.removeAllViews();
        JSONArray items = o.optJSONArray("items");
        if (items == null || items.length() == 0) {
            connList.addView(hint("暫無連線記錄"));
            return;
        }
        int n = Math.min(items.length(), 30);
        List<View> rows = new ArrayList<>();
        for (int k = 0; k < n; k++) {
            JSONObject it = items.optJSONObject(items.length() - 1 - k);
            if (it != null) rows.add(connRow(it));
        }
        connList.addView(u.groupOf(rows, t.surfaceContainer), u.lpMatchWrap());
    }

    private LinearLayout connRow(JSONObject it) {
        LinearLayout r = u.row();
        r.setMinimumHeight(dp(64));
        r.setPadding(dp(16), dp(10), dp(16), dp(10));
        String action = it.optString("action", "proxy");
        int icon, fg, bg;
        String a;
        if ("direct".equals(action)) {
            a = "直連"; icon = R.drawable.ms_trip_origin; fg = t.onSuccessContainer; bg = t.successContainer;
        } else if ("reject".equals(action)) {
            a = "攔截"; icon = R.drawable.ms_block; fg = t.onErrorContainer; bg = t.errorContainer;
        } else {
            a = "代理"; icon = R.drawable.ms_shield_lock; fg = t.onPrimaryContainer; bg = t.primaryContainer;
        }
        FrameLayout av = new FrameLayout(this);
        av.setBackground(u.shape(bg, 99));
        ImageView ic = new ImageView(this);
        ic.setImageResource(icon);
        u.tint(ic, fg);
        av.addView(ic, new FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER));
        r.addView(av, new LinearLayout.LayoutParams(dp(36), dp(36)));
        LinearLayout col = u.col();
        TextView target = u.text(it.optString("target", ""), M3Theme.BODY_L, t.onSurface);
        target.setSingleLine(true);
        target.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        col.addView(target);
        String rule = it.optString("rule", "");
        String meta = it.optString("network", "tcp").toUpperCase(Locale.US) + " · " + a + (rule.isEmpty() ? "" : " · " + rule);
        TextView m = u.text(meta, M3Theme.BODY_S, t.onSurfaceVariant);
        m.setSingleLine(true);
        m.setEllipsize(TextUtils.TruncateAt.END);
        m.setPadding(0, dp(2), 0, 0);
        col.addView(m);
        LinearLayout.LayoutParams cp = u.lpWeight(1);
        cp.leftMargin = dp(14);
        r.addView(col, cp);
        TextView time = tnum(u.text(it.optString("time", ""), M3Theme.LABEL_S, t.onSurfaceVariant));
        time.setPadding(dp(8), 0, 0, 0);
        r.addView(time);
        return r;
    }

    private void clearConnections() {
        if (!VeilVpnService.running) {
            toast("未連線");
            return;
        }
        runAction(() -> {
            try {
                api("DELETE", "/connections", null);
                ui.post(() -> {
                    lastConnJson = "";
                    if (connList != null) {
                        connList.removeAllViews();
                        connList.addView(hint("已清空"));
                    }
                    if (connCountsRow != null) connCountsRow.removeAllViews();
                    toast("已清空連線記錄");
                });
            } catch (Exception e) {
                ui.post(() -> toast("清空失敗"));
            }
        });
    }

    private String buildLogsString() {
        StringBuilder sb = new StringBuilder();
        JSONArray logs = latestLogs;
        if (logs != null && logs.length() > 0) {
            int start = Math.max(0, logs.length() - 60);
            for (int i = start; i < logs.length(); i++) sb.append(logs.optString(i)).append('\n');
        } else {
            List<String> buf = VeilVpnService.getLogsSnapshot();
            int start = Math.max(0, buf.size() - 60);
            for (int i = start; i < buf.size(); i++) sb.append(buf.get(i)).append('\n');
        }
        return sb.length() == 0 ? "（暫無日誌）" : sb.toString().trim();
    }

    private void renderLogs() {
        if (logText == null) return;
        String txt = buildLogsString();
        if (txt.equals(lastLogText)) return;
        lastLogText = txt;
        logText.setText(txt);
    }

    private void copyLogs() {
        copy("veil22-logs", buildLogsString(), "已複製日誌");
    }

    private void clearLogs() {
        VeilVpnService.clearLogs();
        runAction(() -> {
            try {
                api("DELETE", "/logs", null);
            } catch (Exception ignored) {
            }
            ui.post(() -> {
                latestLogs = null;
                lastLogText = "";
                if (logText != null) logText.setText("（暫無日誌）");
                toast("已清空日誌");
            });
        });
    }

    // ====================================================================== actions

    private void toggleLan() {
        store.setAllowLan(!store.isAllowLan());
        styleModeChips();
        suppressSwitch = true;
        if (lanSwitch != null) lanSwitch.setChecked(store.isAllowLan());
        suppressSwitch = false;
        toast(store.isAllowLan() ? "已開啟區網共享（重連生效）" : "已關閉區網共享");
        if (lanIpText != null) lanIpText.setText(lanIpDisplay());
    }

    private void toggleConnMode() {
        boolean vpn = !store.isVpnMode();
        store.setVpnMode(vpn);
        styleModeChips();
        if (VeilVpnService.running && VeilVpnService.activeVpnMode != vpn) {
            toast("已切換為" + (vpn ? " VPN" : "本地代理") + "，重連後生效");
        } else {
            toast("連線方式：" + (vpn ? "VPN（全局 TUN）" : "本地代理"));
        }
        refreshSettingValues();
    }

    private void switchRouteMode(String mode) {
        if (mode.equals(store.getRouteMode())) return;
        store.setRouteMode(mode);
        int idx = routeIndex();
        if (routeSeg != null && routeSeg.selected != idx) routeSeg.setSelected(idx);
        if (routeSegRules != null && routeSegRules.selected != idx) routeSegRules.setSelected(idx);
        final String label = NodeStore.routeModeLong(mode);
        refreshRulesTexts();
        if (VeilVpnService.running && VeilVpnService.statsPort > 0) {
            runAction(() -> {
                try {
                    api("POST", "/route?mode=" + mode, null);
                    ui.post(() -> {
                        try {
                            startService(new Intent(this, VeilVpnService.class)
                                    .setAction(VeilVpnService.ACTION_REFRESH_NOTIF));
                        } catch (Exception ignored) {}
                        toast("已切換為" + label);
                        refreshState();
                    });
                } catch (Exception e) {
                    ui.post(() -> toast("已保存，重連後生效"));
                }
            });
        } else {
            toast("已設為" + label);
            refreshState();
        }
    }

    private void toggleConnection() {
        if (VeilVpnService.running || VeilVpnService.starting
                || System.currentTimeMillis() < optimisticStartUntil) {
            stopTunnel();
        } else {
            startTunnel();
        }
    }

    private void startTunnel() {
        if (store.getSelectedNode() == null) {
            toast("請先匯入一個 veil22:// 節點");
            switchTab(TAB_NODES);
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
            else toast("未授予 VPN 權限，可改用本地代理");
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

    private void copyEndpoint() {
        String host = store.isAllowLan() && lanIp() != null ? lanIp() : "127.0.0.1";
        String ep = "socks5://" + host + ":" + store.getListenPort();
        copy("veil22", ep, "已複製 " + ep);
    }

    private void copyLanEndpoint() {
        String host = lanIp() == null ? "127.0.0.1" : lanIp();
        String ep = "socks5://" + host + ":" + store.getListenPort();
        copy("veil22", ep, "已複製 " + ep + (store.isAllowLan() ? "" : "（需開啟區網共享）"));
    }

    private void copyYaml() {
        copy("veil22-yaml", store.buildBettboxYaml(), "已複製 Bettbox YAML");
    }

    private String lanIpDisplay() {
        String ip = lanIp();
        if (ip == null) return "127.0.0.1:" + store.getListenPort();
        return ip + ":" + store.getListenPort() + (store.isAllowLan() ? " · 區網共享中" : " · 區網未開");
    }

    private String lanIp() {
        if (lanIpResolved) return lanIpCache;
        lanIpResolved = true;
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            String fallback = null;
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (ni.isLoopback() || !ni.isUp() || ni.isPointToPoint()) continue;
                Enumeration<java.net.InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    java.net.InetAddress ia = addrs.nextElement();
                    if (ia.isLoopbackAddress() || ia.isLinkLocalAddress()) continue;
                    if (ia instanceof java.net.Inet4Address && ia.isSiteLocalAddress()) {
                        String s = ia.getHostAddress();
                        if (ni.getName().startsWith("wlan")) {
                            lanIpCache = s;
                            return s;
                        }
                        if (fallback == null) fallback = s;
                    }
                }
            }
            lanIpCache = fallback;
        } catch (Exception ignored) {
        }
        return lanIpCache;
    }

    // ====================================================================== HTTP

    private JSONObject api(String method, String path, String body) throws Exception {
        int port = VeilVpnService.statsPort;
        String token = VeilVpnService.statsToken;
        if (port <= 0) throw new Exception("not running");
        URL url = new URL("http://127.0.0.1:" + port + path);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        try {
            boolean slow = path.startsWith("/ping") || path.startsWith("/check-ip");
            conn.setRequestMethod(method);
            conn.setConnectTimeout(900);
            conn.setReadTimeout(slow ? 9500 : 2500);
            conn.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body.getBytes(StandardCharsets.UTF_8));
                }
            }
            int code = conn.getResponseCode();
            String txt = readAll(conn, code);
            if (code >= 400) throw new Exception("HTTP " + code);
            return txt.isEmpty() ? new JSONObject() : new JSONObject(txt);
        } finally {
            conn.disconnect();
        }
    }

    private static String readAll(HttpURLConnection c, int code) throws Exception {
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        if (in == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        }
    }

    // ====================================================================== formatting

    private static String formatRate(double bps) {
        if (bps < 1024) return String.format(Locale.US, "%.0f B/s", Math.max(0, bps));
        if (bps < 1024 * 1024) return String.format(Locale.US, "%.1f KB/s", bps / 1024);
        if (bps < 1024 * 1024 * 1024) return String.format(Locale.US, "%.2f MB/s", bps / (1024 * 1024));
        return String.format(Locale.US, "%.2f GB/s", bps / (1024 * 1024 * 1024));
    }

    private static String formatBytes(double b) {
        if (b < 1024) return String.format(Locale.US, "%.0f B", Math.max(0, b));
        if (b < 1024 * 1024) return String.format(Locale.US, "%.1f KB", b / 1024);
        if (b < 1024 * 1024 * 1024) return String.format(Locale.US, "%.1f MB", b / (1024 * 1024));
        return String.format(Locale.US, "%.2f GB", b / (1024 * 1024 * 1024));
    }

    private static String formatUptime(long s) {
        s = Math.max(0, s);
        long h = s / 3600, m = (s % 3600) / 60, r = s % 60;
        if (h > 0) return String.format(Locale.US, "%d:%02d:%02d", h, m, r);
        return String.format(Locale.US, "%02d:%02d", m, r);
    }
}
