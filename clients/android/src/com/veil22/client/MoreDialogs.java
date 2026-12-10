package com.veil22.client;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Secondary dialogs for the Bettbox-style Android client (node editing, custom rules,
 * per-app proxy picker, backup import/export). Keeps MainActivity focused on the pages.
 */
final class MoreDialogs {
    private MoreDialogs() {}

    interface Host {
        Context ctx();
        M3Theme colors();
        NodeStore store();
        int dp(int v);
        int dialogTheme();
        Drawable rippleBg(int fill, float radiusDp, int strokeColor, float strokeDp);
        EditText makeInput(String hint, String initial, boolean mono);
        void styleDialog(AlertDialog dlg, int posColor);
        void toast(String msg);
        void onNodesChanged();
        void onSettingsChanged();
        void applyRulesHot();
    }

    private static AlertDialog.Builder builder(Host h, String title) {
        return new AlertDialog.Builder(h.ctx(), h.dialogTheme()).setTitle(title);
    }

    private static LinearLayout column(Host h) {
        LinearLayout box = new LinearLayout(h.ctx());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(h.dp(20), h.dp(12), h.dp(20), h.dp(4));
        return box;
    }

    private static void gap(Host h, LinearLayout box, int dp) {
        box.addView(new View(h.ctx()), new LinearLayout.LayoutParams(1, h.dp(dp)));
    }

    private static void copyText(Host h, String label, String text, String toastMsg) {
        ClipboardManager cm = (ClipboardManager) h.ctx().getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText(label, text));
        h.toast(toastMsg);
    }

    // ------------------------------------------------------------------ Nodes

    static void showImportNode(Host h, String initialUri) {
        LinearLayout box = column(h);
        EditText nameEt = h.makeInput("備註名稱（可留空；批次匯入時忽略）", "", false);
        nameEt.setSingleLine(true);
        box.addView(nameEt);
        gap(h, box, 10);
        EditText uriEt = h.makeInput("veil22://...（每行一條，可批次匯入）", initialUri, true);
        uriEt.setMinLines(3);
        uriEt.setMaxLines(7);
        uriEt.setGravity(Gravity.TOP | Gravity.START);
        box.addView(uriEt);

        AlertDialog dlg = builder(h, "新增節點")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("儲存", (d, w) -> {
                    List<NodeStore.Node> added = h.store().addBatchUris(
                            uriEt.getText().toString(), nameEt.getText().toString());
                    if (added.isEmpty()) {
                        h.toast("連結需以 veil22:// 開頭");
                    } else if (added.size() == 1) {
                        h.toast("已新增：" + added.get(0).name);
                        h.onNodesChanged();
                    } else {
                        h.toast("已批次匯入 " + added.size() + " 個節點");
                        h.onNodesChanged();
                    }
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    static void showEditNode(Host h, NodeStore.Node n) {
        LinearLayout box = column(h);
        EditText nameEt = h.makeInput("備註名稱", n.name, false);
        nameEt.setSingleLine(true);
        box.addView(nameEt);
        gap(h, box, 10);
        EditText uriEt = h.makeInput("veil22://...", n.uri, true);
        uriEt.setMinLines(3);
        uriEt.setMaxLines(6);
        uriEt.setGravity(Gravity.TOP | Gravity.START);
        box.addView(uriEt);

        AlertDialog dlg = builder(h, "編輯節點")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("儲存", (d, w) -> {
                    NodeStore.Node updated = h.store().updateNode(n.id, uriEt.getText().toString(), nameEt.getText().toString());
                    if (updated != null) {
                        h.toast("已更新：" + updated.name);
                        h.onNodesChanged();
                    } else {
                        h.toast("無效的 veil22:// 連結（需含埠號與金鑰）");
                    }
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    static void confirmDeleteNode(Host h, NodeStore.Node n) {
        AlertDialog dlg = builder(h, "刪除節點")
                .setMessage("確定要移除「" + n.name + "」？")
                .setNegativeButton("取消", null)
                .setPositiveButton("刪除", (d, w) -> {
                    h.store().deleteNode(n.id);
                    h.onNodesChanged();
                })
                .create();
        h.styleDialog(dlg, h.colors().error);
    }

    static void showNodeActions(Host h, NodeStore.Node n) {
        AlertDialog dlg = builder(h, n.name)
                .setItems(new String[]{"編輯節點", "複製 veil22:// 連結", "刪除節點"}, (d, which) -> {
                    if (which == 0) {
                        showEditNode(h, n);
                    } else if (which == 1) {
                        copyText(h, "veil22", n.uri, "已複製連結");
                    } else {
                        confirmDeleteNode(h, n);
                    }
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    // ------------------------------------------------------------------ Rules

    static void showCustomRulesDialog(Host h) {
        LinearLayout box = column(h);
        EditText et = h.makeInput("每行一條，例如：\nDOMAIN-SUFFIX,example.com,DIRECT\nIP-CIDR,192.168.50.0/24,DIRECT,no-resolve\nDST-PORT,8443,REJECT",
                h.store().getCustomRulesText(), true);
        et.setMinLines(8);
        et.setMaxLines(14);
        et.setGravity(Gravity.TOP | Gravity.START);
        et.setTextSize(11.5f);
        box.addView(et);
        gap(h, box, 8);
        TextView hint = new TextView(h.ctx());
        hint.setText("支援 DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / DST-PORT，"
                + "可直接貼上 YAML 清單（- 'DOMAIN-SUFFIX,foo.com,DIRECT'）。自訂規則優先於內建大陸表。");
        hint.setTextColor(h.colors().onSurfaceVariant);
        hint.setTextSize(10);
        box.addView(hint);

        AlertDialog dlg = builder(h, "自訂規則（相容 Clash / Bettbox 語法）")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("套用", (d, w) -> {
                    h.store().setCustomRulesText(et.getText().toString());
                    h.applyRulesHot();
                    h.onSettingsChanged();
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    static void showDirectDnsDialog(Host h) {
        LinearLayout box = column(h);
        EditText et = h.makeInput("223.5.5.5, 119.29.29.29", h.store().getDirectDnsText(), true);
        et.setSingleLine(true);
        box.addView(et);
        gap(h, box, 8);
        TextView hint = new TextView(h.ctx());
        hint.setText("規則模式下，大陸域名會改用這組 DNS 取最快 CDN IP；留空恢復預設。");
        hint.setTextColor(h.colors().onSurfaceVariant);
        hint.setTextSize(10);
        box.addView(hint);

        AlertDialog dlg = builder(h, "直連 DNS")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("套用", (d, w) -> {
                    h.store().setDirectDnsText(et.getText().toString());
                    h.applyRulesHot();
                    h.onSettingsChanged();
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    // ------------------------------------------------------------------ Settings

    static void showPortDialog(Host h) {
        LinearLayout box = column(h);
        EditText et = h.makeInput("10808", String.valueOf(h.store().getListenPort()), true);
        et.setSingleLine(true);
        et.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        et.setSelection(et.getText().length());
        box.addView(et);

        AlertDialog dlg = builder(h, "本地混合埠號 (1024-65535)")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("確定", (d, w) -> {
                    try {
                        int p = Integer.parseInt(et.getText().toString().trim());
                        if (p >= 1024 && p <= 65535) {
                            h.store().setListenPort(p);
                            h.onSettingsChanged();
                            h.toast("已更新埠號（重連生效）");
                        } else {
                            h.toast("範圍需在 1024-65535");
                        }
                    } catch (Exception ignored) {
                        h.toast("請輸入數字");
                    }
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }

    static void showPerAppPicker(Host h) {
        final Context ctx = h.ctx();
        final PackageManager pm = ctx.getPackageManager();
        h.toast("正在讀取應用程式清單…");
        new Thread(() -> {
            final List<ResolveInfo> ris = pm.queryIntentActivities(
                    new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0);
            final Set<String> seen = new HashSet<>();
            final List<String[]> apps = new ArrayList<>();
            for (ResolveInfo ri : ris) {
                if (ri.activityInfo == null) continue;
                String pkg = ri.activityInfo.packageName;
                if (!seen.add(pkg)) continue;
                String label;
                try {
                    CharSequence cs = ri.loadLabel(pm);
                    label = cs == null ? pkg : cs.toString();
                } catch (Exception e) {
                    label = pkg;
                }
                apps.add(new String[]{label, pkg});
            }
            Collections.sort(apps, (a, b) -> a[0].compareToIgnoreCase(b[0]));

            Activity act = (Activity) ctx;
            act.runOnUiThread(() -> {
                if (act.isFinishing() || act.isDestroyed()) return;
                final NodeStore st = h.store();
                LinearLayout box = column(h);
                box.setPadding(h.dp(16), h.dp(10), h.dp(16), h.dp(6));

                final String[] modeNames = {"關閉", "繞過選中 App", "僅代理選中 App"};
                final String[] modeKeys = {"off", "bypass", "only"};
                LinearLayout modeRow = new LinearLayout(ctx);
                modeRow.setOrientation(LinearLayout.HORIZONTAL);
                modeRow.setGravity(Gravity.CENTER_VERTICAL);
                final TextView[] modeBtns = new TextView[3];
                final int[] modeSel = {indexOf(modeKeys, st.getPerAppMode())};
                for (int i = 0; i < 3; i++) {
                    final int idx = i;
                    TextView b = new TextView(ctx);
                    b.setText(modeNames[i]);
                    b.setTextSize(11.5f);
                    b.setGravity(Gravity.CENTER);
                    b.setPadding(h.dp(10), h.dp(5), h.dp(10), h.dp(5));
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                    if (i > 0) lp.leftMargin = h.dp(5);
                    modeRow.addView(b, lp);
                    modeBtns[i] = b;
                    b.setOnClickListener(v -> {
                        modeSel[0] = idx;
                        restyleModes(h, modeBtns, modeSel[0]);
                    });
                }
                restyleModes(h, modeBtns, modeSel[0]);
                box.addView(modeRow);

                TextView hint = new TextView(ctx);
                hint.setText("僅 VPN 模式生效；Veil22 自身永遠排除以防迴圈。");
                hint.setTextColor(h.colors().onSurfaceVariant);
                hint.setTextSize(10);
                hint.setPadding(0, h.dp(6), 0, h.dp(8));
                box.addView(hint);

                CharSequence[] labels = new CharSequence[apps.size()];
                for (int i = 0; i < apps.size(); i++) labels[i] = apps.get(i)[0];
                ListView lv = new ListView(ctx);
                lv.setChoiceMode(ListView.CHOICE_MODE_MULTIPLE);
                lv.setAdapter(new ArrayAdapter<CharSequence>(ctx,
                        android.R.layout.simple_list_item_multiple_choice, labels));
                Set<String> chosen = st.getPerAppPackages();
                for (int i = 0; i < apps.size(); i++) {
                    if (chosen.contains(apps.get(i)[1])) lv.setItemChecked(i, true);
                }
                box.addView(lv, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, h.dp(330)));

                AlertDialog dlg = builder(h, "分應用代理")
                        .setView(box)
                        .setNegativeButton("取消", null)
                        .setPositiveButton("儲存", (d, w) -> {
                            // Preserve previously saved non-launcher packages (e.g. from backup JSON).
                            Set<String> picked = new HashSet<>(chosen);
                            for (int i = 0; i < apps.size(); i++) {
                                String pkg = apps.get(i)[1];
                                if (lv.isItemChecked(i)) picked.add(pkg);
                                else picked.remove(pkg);
                            }
                            st.setPerAppMode(modeKeys[modeSel[0]]);
                            st.setPerAppPackages(picked);
                            h.onSettingsChanged();
                            h.toast("已儲存（重連後生效）");
                        })
                        .create();
                h.styleDialog(dlg, h.colors().primary);
            });
        }, "veil22-applist").start();
    }

    private static void restyleModes(Host h, TextView[] btns, int sel) {
        for (int i = 0; i < btns.length; i++) {
            boolean on = (i == sel);
            btns[i].setBackground(h.rippleBg(on ? h.colors().primary : h.colors().surfaceContainerHighest, 8, 0, 0));
            btns[i].setTextColor(on ? h.colors().onPrimary : h.colors().onSurfaceVariant);
        }
    }

    private static int indexOf(String[] arr, String v) {
        for (int i = 0; i < arr.length; i++) {
            if (arr[i].equals(v)) return i;
        }
        return 0;
    }

    // ------------------------------------------------------------------ Backup

    static void exportBackup(Host h) {
        String json = h.store().exportBackupJson();
        copyText(h, "veil22-backup", json, "已複製配置 JSON 到剪貼簿");
        Intent send = new Intent(Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_SUBJECT, "veil22-backup.json")
                .putExtra(Intent.EXTRA_TEXT, json);
        try {
            h.ctx().startActivity(Intent.createChooser(send, "匯出 Veil22 配置"));
        } catch (Exception ignored) {
        }
    }

    static void showBackupImport(Host h) {
        LinearLayout box = column(h);
        EditText et = h.makeInput("貼上先前匯出的 JSON", "", true);
        et.setMinLines(6);
        et.setMaxLines(12);
        et.setGravity(Gravity.TOP | Gravity.START);
        et.setTextSize(11f);
        box.addView(et);

        AlertDialog dlg = builder(h, "匯入配置")
                .setView(box)
                .setNegativeButton("取消", null)
                .setPositiveButton("匯入", (d, w) -> {
                    int n = h.store().importBackupJson(et.getText().toString());
                    if (n < 0) {
                        h.toast("JSON 格式錯誤");
                    } else {
                        h.toast("已匯入 " + n + " 個節點與設定");
                        h.onNodesChanged();
                        h.onSettingsChanged();
                    }
                })
                .create();
        h.styleDialog(dlg, h.colors().primary);
    }
}
