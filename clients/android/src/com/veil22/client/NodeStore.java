package com.veil22.client;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

public final class NodeStore {
    private static final String PREFS = "veil22_store";
    private static final String KEY_NODES = "nodes_json";
    private static final String KEY_SELECTED = "selected_id";
    private static final String KEY_VPN_MODE = "vpn_mode";
    private static final String KEY_ROUTE_MODE = "route_mode";
    private static final String KEY_PORT = "listen_port";
    private static final String KEY_CONNS = "pool_conns";
    private static final String KEY_WIN_MB = "stream_win_mb";
    private static final String KEY_LAN = "allow_lan";

    // v1.2 Bettbox-inspired additions (100% backward compatible)
    private static final String KEY_THEME = "theme_mode"; // system | light | dark
    private static final String KEY_IP_MASKED = "ip_masked";
    private static final String KEY_DYNAMIC_COLOR = "dynamic_color";
    private static final String KEY_OPT_APPLE = "opt_apple_cn";
    private static final String KEY_OPT_MS = "opt_ms_cn";
    private static final String KEY_OPT_GAMES = "opt_games_cn";
    private static final String KEY_OPT_SYNO = "opt_synology";
    private static final String KEY_OPT_PRIV = "opt_bypass_priv";
    private static final String KEY_OPT_QUIC = "opt_block_quic";
    private static final String KEY_OPT_AD = "opt_adblock";
    private static final String KEY_CUSTOM_RULES = "custom_rules_text";
    private static final String KEY_DIRECT_DNS = "direct_dns_text";
    private static final String KEY_PER_APP_MODE = "per_app_mode"; // off | bypass | only
    private static final String KEY_PER_APP_PKGS = "per_app_pkgs";

    private static final class RegionRule {
        final String flag;
        final Pattern pat;
        RegionRule(String flag, String regex) {
            this.flag = flag;
            this.pat = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        }
    }

    // Aligned with Bettbox regionDefinitions; matches HK01/JP02/US1 as well as HK/JP/US.
    private static final RegionRule[] REGION_RULES = new RegionRule[]{
            new RegionRule("\uD83C\uDDED\uD83C\uDDF0", "\uD83C\uDDED\uD83C\uDDF0|香港|hong\\s*kong|(?<![a-z])hkg?(?![a-z])"),
            new RegionRule("\uD83C\uDDEF\uD83C\uDDF5", "\uD83C\uDDEF\uD83C\uDDF5|日本|東京|东京|大阪|京都|tokyo|osaka|japan|(?<![a-z])jpn?(?![a-z])"),
            new RegionRule("\uD83C\uDDFA\uD83C\uDDF8", "\uD83C\uDDFA\uD83C\uDDF8|美國|美国|紐約|纽约|洛杉磯|洛杉矶|舊金山|旧金山|西雅圖|西雅图|聖何塞|圣何塞|silicon|dallas|chicago|america|united\\s*states|(?<![a-z])usa?(?![a-z])"),
            new RegionRule("\uD83C\uDDF8\uD83C\uDDEC", "\uD83C\uDDF8\uD83C\uDDEC|新加坡|獅城|狮城|singapore|(?<![a-z])sgp?(?![a-z])"),
            new RegionRule("\uD83C\uDDF9\uD83C\uDDFC", "\uD83C\uDDF9\uD83C\uDDFC|台灣|台湾|台北|高雄|taiwan|taipei|(?<![a-z])twn?(?![a-z])"),
            new RegionRule("\uD83C\uDDF0\uD83C\uDDF7", "\uD83C\uDDF0\uD83C\uDDF7|韓國|韩国|南韓|南韩|首爾|首尔|korea|seoul|(?<![a-z])(?:kor?|kr)(?![a-z])"),
            new RegionRule("\uD83C\uDDEC\uD83C\uDDE7", "\uD83C\uDDEC\uD83C\uDDE7|英國|英国|倫敦|伦敦|london|(?<![a-z])(?:uk|gb)(?![a-z])"),
            new RegionRule("\uD83C\uDDE9\uD83C\uDDEA", "\uD83C\uDDE9\uD83C\uDDEA|德國|德国|法蘭克福|法兰克福|frankfurt|germany|(?<![a-z])de(?![a-z])"),
            new RegionRule("\uD83C\uDDEB\uD83C\uDDF7", "\uD83C\uDDEB\uD83C\uDDF7|法國|法国|巴黎|paris|france|(?<![a-z])fr(?![a-z])"),
            new RegionRule("\uD83C\uDDF3\uD83C\uDDF1", "\uD83C\uDDF3\uD83C\uDDF1|荷蘭|荷兰|阿姆斯特丹|amsterdam|(?<![a-z])nl(?![a-z])"),
            new RegionRule("\uD83C\uDDE8\uD83C\uDDE6", "\uD83C\uDDE8\uD83C\uDDE6|加拿大|多倫多|多伦多|溫哥華|温哥华|canada|(?<![a-z])ca(?![a-z])"),
            new RegionRule("\uD83C\uDDE6\uD83C\uDDFA", "\uD83C\uDDE6\uD83C\uDDFA|澳洲|澳大利亞|澳大利亚|雪梨|悉尼|sydney|(?<![a-z])au(?![a-z])"),
    };

    static boolean hasVeilScheme(String s) {
        return s != null && s.regionMatches(true, 0, "veil22://", 0, 9);
    }

    public static String detectRegionFlag(String name) {
        if (name == null || name.isEmpty()) return "";
        for (RegionRule rr : REGION_RULES) {
            if (rr.pat.matcher(name).find()) return rr.flag;
        }
        return "";
    }

    public static String countryCodeToFlag(String code) {
        if (code == null || code.length() != 2) return "";
        String up = code.toUpperCase(Locale.US);
        char c1 = up.charAt(0), c2 = up.charAt(1);
        if (c1 < 'A' || c1 > 'Z' || c2 < 'A' || c2 > 'Z') return "";
        return new String(Character.toChars(0x1F1E6 + (c1 - 'A')))
                + new String(Character.toChars(0x1F1E6 + (c2 - 'A')));
    }

    public static String maskIp(String ip) {
        if (ip == null || ip.isEmpty()) return "***.***.***.***";
        if (ip.contains(":")) return "****:****:****";
        String[] parts = ip.split("\\.");
        if (parts.length == 4) return parts[0] + ".***.***." + parts[3];
        return "***.***.***.***";
    }

    public static final class Node {
        public String id;
        public String name;
        public String uri;
        public String server;
        public String sni;
        public String mode;
        public String cipher;
        public boolean pq;

        public String hostOnly() {
            if (server == null) return "";
            if (server.startsWith("[")) {
                int end = server.indexOf(']');
                if (end > 1) return server.substring(1, end);
            }
            int first = server.indexOf(':');
            int last = server.lastIndexOf(':');
            if (first != last) return server; // bare IPv6 without port
            return last > 0 ? server.substring(0, last) : server;
        }

        public int portOnly() {
            if (server == null) return 443;
            int idx;
            if (server.startsWith("[")) {
                int end = server.indexOf(']');
                if (end < 0 || end + 1 >= server.length() || server.charAt(end + 1) != ':') return 443;
                idx = end + 1;
            } else {
                int first = server.indexOf(':');
                idx = server.lastIndexOf(':');
                if (first != idx) return 443; // bare IPv6 without port
            }
            if (idx > 0 && idx + 1 < server.length()) {
                try {
                    int p = Integer.parseInt(server.substring(idx + 1));
                    if (p >= 1 && p <= 65535) return p;
                } catch (Exception ignored) {}
            }
            return 443;
        }

        public String regionFlag() {
            return detectRegionFlag(name);
        }

        public String shortModeLabel() {
            return "direct-aead".equals(mode) ? "AEAD" : "Phantom";
        }

        public static Node parseUri(String raw, String customName) {
            if (raw == null) return null;
            String trimmed = raw.trim();
            if (!hasVeilScheme(trimmed)) return null;
            try {
                Uri u = Uri.parse(trimmed);
                String host = u.getHost();
                String user = u.getUserInfo();
                if (host == null || host.isEmpty() || user == null || user.isEmpty()) {
                    return null;
                }
                int rawPort = u.getPort();
                if (rawPort <= 0 || rawPort > 65535) {
                    return null;
                }
                String mode = u.getQueryParameter("mode");
                String normMode = (mode != null && !mode.isEmpty()) ? mode.toLowerCase(Locale.ROOT) : "phantom-tls";
                if (!"phantom-tls".equals(normMode) && !"direct-aead".equals(normMode)) {
                    return null;
                }
                Node n = new Node();
                n.id = UUID.randomUUID().toString();
                n.uri = trimmed;
                String fh = (host.contains(":") && !host.startsWith("[")) ? ("[" + host + "]") : host;
                n.server = fh + ":" + rawPort;
                n.mode = normMode;
                String sni = u.getQueryParameter("sni");
                n.sni = sni != null ? sni : "";
                String cipher = u.getQueryParameter("cipher");
                n.cipher = (cipher != null && !cipher.isEmpty()) ? cipher : "aes-256-gcm";
                String pq = u.getQueryParameter("pq");
                n.pq = !("0".equals(pq) || "false".equalsIgnoreCase(pq));
                String frag = u.getFragment();
                if (customName != null && !customName.trim().isEmpty()) {
                    n.name = customName.trim();
                } else if (frag != null && !frag.trim().isEmpty()) {
                    n.name = frag.trim();
                } else {
                    n.name = host;
                }
                return n;
            } catch (Exception e) {
                return null;
            }
        }

        public JSONObject toJson() throws Exception {
            JSONObject o = new JSONObject();
            o.put("id", id);
            o.put("name", name);
            o.put("uri", uri);
            o.put("server", server);
            o.put("sni", sni);
            o.put("mode", mode);
            o.put("cipher", cipher);
            o.put("pq", pq);
            return o;
        }

        public static Node fromJson(JSONObject o) {
            Node n = new Node();
            n.id = o.optString("id", UUID.randomUUID().toString());
            n.name = o.optString("name", "Veil22");
            n.uri = o.optString("uri", "");
            n.server = o.optString("server", "");
            n.sni = o.optString("sni", "");
            n.mode = o.optString("mode", "phantom-tls");
            n.cipher = o.optString("cipher", "aes-256-gcm");
            n.pq = o.optBoolean("pq", true);
            return n;
        }
    }

    private static final Object cacheLock = new Object();
    private static String cachedNodesJson = null;
    private static List<Node> cachedNodes = null;

    private final Context appCtx;
    private final SharedPreferences sp;

    public NodeStore(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.sp = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public List<Node> getNodes() {
        String raw = sp.getString(KEY_NODES, "[]");
        synchronized (cacheLock) {
            if (raw.equals(cachedNodesJson) && cachedNodes != null) {
                return new ArrayList<>(cachedNodes);
            }
            List<Node> list = new ArrayList<>();
            try {
                JSONArray arr = new JSONArray(raw);
                for (int i = 0; i < arr.length(); i++) {
                    list.add(Node.fromJson(arr.getJSONObject(i)));
                }
            } catch (Exception ignored) {
            }
            cachedNodesJson = raw;
            cachedNodes = list;
            return new ArrayList<>(list);
        }
    }

    public void saveNodes(List<Node> nodes) {
        try {
            JSONArray arr = new JSONArray();
            for (Node n : nodes) arr.put(n.toJson());
            String raw = arr.toString();
            synchronized (cacheLock) {
                cachedNodesJson = raw;
                cachedNodes = new ArrayList<>(nodes);
            }
            sp.edit().putString(KEY_NODES, raw).apply();
        } catch (Exception ignored) {
        }
    }

    public Node addUri(String raw, String customName) {
        Node n = Node.parseUri(raw, customName);
        if (n == null) return null;
        List<Node> list = getNodes();
        list.add(n);
        saveNodes(list);
        setSelectedId(n.id);
        return n;
    }

    public List<Node> addBatchUris(String raw, String customName) {
        List<Node> added = new ArrayList<>();
        if (raw == null) return added;
        String[] lines = raw.replace("\r\n", "\n").split("\n");
        List<String> valid = new ArrayList<>();
        for (String l : lines) {
            String t = l.trim();
            if (hasVeilScheme(t)) valid.add(t);
        }
        if (valid.isEmpty()) return added;
        List<Node> list = getNodes();
        for (String line : valid) {
            String cn = (valid.size() == 1) ? customName : null;
            Node n = Node.parseUri(line, cn);
            if (n != null) {
                list.add(n);
                added.add(n);
            }
        }
        if (!added.isEmpty()) {
            saveNodes(list);
            if (getSelectedId().isEmpty() || added.size() == 1) {
                setSelectedId(added.get(added.size() - 1).id);
            }
        }
        return added;
    }

    public Node updateNode(String id, String rawUri, String customName) {
        Node parsed = Node.parseUri(rawUri, customName);
        if (parsed == null) return null;
        parsed.id = id;
        List<Node> list = getNodes();
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).id.equals(id)) {
                list.set(i, parsed);
                saveNodes(list);
                return parsed;
            }
        }
        return null;
    }

    public void deleteNode(String id) {
        List<Node> list = getNodes();
        list.removeIf(n -> n.id.equals(id));
        saveNodes(list);
        if (id.equals(getSelectedId())) {
            setSelectedId(list.isEmpty() ? "" : list.get(0).id);
        }
    }

    public String getSelectedId() { return sp.getString(KEY_SELECTED, ""); }
    public void setSelectedId(String id) { sp.edit().putString(KEY_SELECTED, id != null ? id : "").apply(); }

    public Node getSelectedNode() {
        List<Node> list = getNodes();
        String sid = getSelectedId();
        for (Node n : list) {
            if (n.id.equals(sid)) return n;
        }
        return list.isEmpty() ? null : list.get(0);
    }

    public boolean isVpnMode() { return sp.getBoolean(KEY_VPN_MODE, true); }
    public void setVpnMode(boolean v) { sp.edit().putBoolean(KEY_VPN_MODE, v).apply(); }

    public String getRouteMode() {
        String m = sp.getString(KEY_ROUTE_MODE, "rule");
        if ("global".equals(m) || "direct".equals(m)) return m;
        return "rule";
    }
    public void setRouteMode(String m) {
        String norm = ("global".equals(m) || "direct".equals(m)) ? m : "rule";
        sp.edit().putString(KEY_ROUTE_MODE, norm).apply();
    }

    public static String routeModeShort(String m) {
        if ("global".equals(m)) return "全局";
        if ("direct".equals(m)) return "直連";
        return "規則";
    }

    public static String routeModeLong(String m) {
        if ("global".equals(m)) return "全局代理";
        if ("direct".equals(m)) return "全部直連";
        return "規則分流";
    }

    public String getThemeMode() {
        String t = sp.getString(KEY_THEME, "system");
        if ("light".equals(t) || "dark".equals(t)) return t;
        return "system";
    }
    public void setThemeMode(String t) {
        String norm = ("light".equals(t) || "dark".equals(t)) ? t : "system";
        sp.edit().putString(KEY_THEME, norm).apply();
    }

    public boolean isDynamicColor() { return sp.getBoolean(KEY_DYNAMIC_COLOR, true); }
    public void setDynamicColor(boolean v) { sp.edit().putBoolean(KEY_DYNAMIC_COLOR, v).apply(); }

    public boolean isIpMasked() { return sp.getBoolean(KEY_IP_MASKED, false); }
    public void setIpMasked(boolean v) { sp.edit().putBoolean(KEY_IP_MASKED, v).apply(); }

    public int getListenPort() { return sp.getInt(KEY_PORT, 10808); }
    public void setListenPort(int p) { sp.edit().putInt(KEY_PORT, Math.max(1024, Math.min(65535, p))).apply(); }

    public int getPoolConns() { return sp.getInt(KEY_CONNS, 2); }
    public void setPoolConns(int c) { sp.edit().putInt(KEY_CONNS, Math.max(1, Math.min(16, c))).apply(); }

    public int getStreamWinMB() { return sp.getInt(KEY_WIN_MB, 8); }
    public void setStreamWinMB(int m) { sp.edit().putInt(KEY_WIN_MB, Math.max(1, Math.min(32, m))).apply(); }

    public boolean isAllowLan() { return sp.getBoolean(KEY_LAN, false); }
    public void setAllowLan(boolean b) { sp.edit().putBoolean(KEY_LAN, b).apply(); }

    // Bettbox-aligned rule options
    public boolean isAppleCnDirect() { return sp.getBoolean(KEY_OPT_APPLE, true); }
    public void setAppleCnDirect(boolean v) { sp.edit().putBoolean(KEY_OPT_APPLE, v).apply(); }

    public boolean isMicrosoftCnDirect() { return sp.getBoolean(KEY_OPT_MS, true); }
    public void setMicrosoftCnDirect(boolean v) { sp.edit().putBoolean(KEY_OPT_MS, v).apply(); }

    public boolean isGamesCnDirect() { return sp.getBoolean(KEY_OPT_GAMES, true); }
    public void setGamesCnDirect(boolean v) { sp.edit().putBoolean(KEY_OPT_GAMES, v).apply(); }

    public boolean isSynologyDirect() { return sp.getBoolean(KEY_OPT_SYNO, true); }
    public void setSynologyDirect(boolean v) { sp.edit().putBoolean(KEY_OPT_SYNO, v).apply(); }

    public boolean isBypassPrivate() { return sp.getBoolean(KEY_OPT_PRIV, true); }
    public void setBypassPrivate(boolean v) { sp.edit().putBoolean(KEY_OPT_PRIV, v).apply(); }

    public boolean isBlockQuic() { return sp.getBoolean(KEY_OPT_QUIC, true); }
    public void setBlockQuic(boolean v) { sp.edit().putBoolean(KEY_OPT_QUIC, v).apply(); }

    public boolean isAdBlock() { return sp.getBoolean(KEY_OPT_AD, false); }
    public void setAdBlock(boolean v) { sp.edit().putBoolean(KEY_OPT_AD, v).apply(); }

    public String getCustomRulesText() { return sp.getString(KEY_CUSTOM_RULES, ""); }
    public void setCustomRulesText(String t) { sp.edit().putString(KEY_CUSTOM_RULES, t != null ? t : "").apply(); }

    public int getCustomRuleCount() {
        String txt = getCustomRulesText();
        if (txt.isEmpty()) return 0;
        int n = 0;
        for (String line : txt.replace("\r\n", "\n").split("\n")) {
            String t = line.trim();
            if (!t.isEmpty() && !t.startsWith("#") && !t.startsWith("//")
                    && !"rules:".equalsIgnoreCase(t) && !"payload:".equalsIgnoreCase(t)) {
                n++;
            }
        }
        return n;
    }

    public String getDirectDnsText() { return sp.getString(KEY_DIRECT_DNS, "223.5.5.5, 119.29.29.29"); }
    public void setDirectDnsText(String t) {
        String v = (t == null || t.trim().isEmpty()) ? "223.5.5.5, 119.29.29.29" : t.trim();
        sp.edit().putString(KEY_DIRECT_DNS, v).apply();
    }

    // Per-App Proxy (Android VPN split tunneling)
    public String getPerAppMode() {
        String m = sp.getString(KEY_PER_APP_MODE, "off");
        if ("bypass".equals(m) || "only".equals(m)) return m;
        return "off";
    }
    public void setPerAppMode(String m) {
        String norm = ("bypass".equals(m) || "only".equals(m)) ? m : "off";
        sp.edit().putString(KEY_PER_APP_MODE, norm).apply();
    }

    public Set<String> getPerAppPackages() {
        Set<String> s = sp.getStringSet(KEY_PER_APP_PKGS, null);
        return s == null ? new HashSet<>() : new HashSet<>(s);
    }
    public void setPerAppPackages(Set<String> pkgs) {
        sp.edit().putStringSet(KEY_PER_APP_PKGS, pkgs == null ? new HashSet<>() : new HashSet<>(pkgs)).apply();
    }

    public JSONObject buildRuleOptionsJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("apple_cn_direct", isAppleCnDirect());
            o.put("microsoft_cn_direct", isMicrosoftCnDirect());
            o.put("games_cn_direct", isGamesCnDirect());
            o.put("synology_direct", isSynologyDirect());
            o.put("bypass_private", isBypassPrivate());
            o.put("block_quic", isBlockQuic());
            o.put("adblock", isAdBlock());

            JSONArray rulesArr = new JSONArray();
            for (String line : getCustomRulesText().replace("\r\n", "\n").split("\n")) {
                String t = line.trim();
                if (!t.isEmpty()) rulesArr.put(t);
            }
            o.put("custom_rules", rulesArr);

            JSONArray dnsArr = new JSONArray();
            for (String part : getDirectDnsText().split("[,;\\s]+")) {
                String t = part.trim();
                if (!t.isEmpty()) dnsArr.put(t);
            }
            o.put("direct_dns", dnsArr);
        } catch (Exception ignored) {
        }
        return o;
    }

    public File writeRulesFile() {
        try {
            File dir = appCtx.getFilesDir();
            File tmp = new File(dir, "rules.json.tmp");
            File f = new File(dir, "rules.json");
            byte[] data = buildRuleOptionsJson().toString().getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(data);
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            tmp.setReadable(true, true);
            //noinspection ResultOfMethodCallIgnored
            tmp.setWritable(false, false);
            //noinspection ResultOfMethodCallIgnored
            tmp.setWritable(true, true);
            if (!tmp.renameTo(f)) {
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    fos.write(data);
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            return f;
        } catch (Exception e) {
            return null;
        }
    }

    public String buildBettboxYaml() {
        Node sel = getSelectedNode();
        String name = (sel != null && sel.name != null && !sel.name.isEmpty()) ? sel.name : "Veil22";
        String safe = name
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\r", " ")
                .replace("\n", " ");
        return "proxies:\n"
                + "  - name: \"" + safe + " (Veil22)\"\n"
                + "    type: socks5\n"
                + "    server: 127.0.0.1\n"
                + "    port: " + getListenPort() + "\n"
                + "    udp: true\n";
    }

    public String exportBackupJson() {
        try {
            JSONObject root = new JSONObject();
            root.put("version", "1.2.1");
            JSONArray nodes = new JSONArray();
            for (Node n : getNodes()) nodes.put(n.toJson());
            root.put("profiles", nodes);
            root.put("route_mode", getRouteMode());
            root.put("vpn_mode", isVpnMode());
            root.put("listen_port", getListenPort());
            root.put("pool_conns", getPoolConns());
            root.put("stream_win_mb", getStreamWinMB());
            root.put("allow_lan", isAllowLan());
            root.put("theme_mode", getThemeMode());
            root.put("dynamic_color", isDynamicColor());
            root.put("ip_masked", isIpMasked());
            root.put("rule_options", buildRuleOptionsJson());
            root.put("per_app_mode", getPerAppMode());
            JSONArray pkgs = new JSONArray();
            for (String p : getPerAppPackages()) pkgs.put(p);
            root.put("per_app_packages", pkgs);
            return root.toString(2);
        } catch (Exception e) {
            return "{}";
        }
    }

    public int importBackupJson(String raw) {
        try {
            JSONObject root = new JSONObject(raw);
            JSONArray arr = root.optJSONArray("profiles");
            int importedNodes = 0;
            if (arr != null) {
                List<Node> list = new ArrayList<>();
                for (int i = 0; i < arr.length(); i++) {
                    Node n = Node.fromJson(arr.getJSONObject(i));
                    if (hasVeilScheme(n.uri)) {
                        list.add(n);
                        importedNodes++;
                    }
                }
                if (!list.isEmpty()) {
                    saveNodes(list);
                    setSelectedId(list.get(0).id);
                }
            }
            if (root.has("route_mode")) setRouteMode(root.optString("route_mode", "rule"));
            else if (root.has("routeMode")) setRouteMode(root.optString("routeMode", "rule"));
            if (root.has("vpn_mode")) setVpnMode(root.optBoolean("vpn_mode", true));
            if (root.has("listen_port")) setListenPort(root.optInt("listen_port", 10808));
            else if (root.has("listenPort")) setListenPort(root.optInt("listenPort", 10808));
            if (root.has("pool_conns")) setPoolConns(root.optInt("pool_conns", 2));
            else if (root.has("poolConnections")) setPoolConns(root.optInt("poolConnections", 2));
            if (root.has("stream_win_mb")) setStreamWinMB(root.optInt("stream_win_mb", 8));
            else if (root.has("streamWindowMB")) setStreamWinMB(root.optInt("streamWindowMB", 8));
            if (root.has("allow_lan")) setAllowLan(root.optBoolean("allow_lan", false));
            else if (root.has("allowLAN")) setAllowLan(root.optBoolean("allowLAN", false));
            if (root.has("theme_mode")) setThemeMode(root.optString("theme_mode", "system"));
            else if (root.has("themeMode")) setThemeMode(root.optString("themeMode", "system"));
            if (root.has("dynamic_color")) setDynamicColor(root.optBoolean("dynamic_color", true));
            if (root.has("ip_masked")) setIpMasked(root.optBoolean("ip_masked", false));
            else if (root.has("ipMasked")) setIpMasked(root.optBoolean("ipMasked", false));

            JSONObject ro = root.optJSONObject("rule_options");
            if (ro == null) ro = root.optJSONObject("ruleOptions"); // cross-import from macOS backup!
            if (ro != null) {
                setAppleCnDirect(ro.optBoolean("apple_cn_direct", true));
                setMicrosoftCnDirect(ro.optBoolean("microsoft_cn_direct", true));
                setGamesCnDirect(ro.optBoolean("games_cn_direct", true));
                setSynologyDirect(ro.optBoolean("synology_direct", true));
                setBypassPrivate(ro.optBoolean("bypass_private", true));
                setBlockQuic(ro.optBoolean("block_quic", true));
                setAdBlock(ro.optBoolean("adblock", false));
                JSONArray cr = ro.optJSONArray("custom_rules");
                if (cr != null) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < cr.length(); i++) {
                        if (i > 0) sb.append('\n');
                        sb.append(cr.optString(i));
                    }
                    setCustomRulesText(sb.toString());
                }
                JSONArray dn = ro.optJSONArray("direct_dns");
                if (dn != null && dn.length() > 0) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < dn.length(); i++) {
                        if (i > 0) sb.append(", ");
                        sb.append(dn.optString(i));
                    }
                    setDirectDnsText(sb.toString());
                }
            }
            if (root.has("per_app_mode")) setPerAppMode(root.optString("per_app_mode", "off"));
            JSONArray pkgs = root.optJSONArray("per_app_packages");
            if (pkgs != null) {
                Set<String> set = new HashSet<>();
                for (int i = 0; i < pkgs.length(); i++) set.add(pkgs.optString(i));
                setPerAppPackages(set);
            }
            writeRulesFile();
            return importedNodes;
        } catch (Exception e) {
            return -1;
        }
    }
}
