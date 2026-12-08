package com.veil22.client;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public final class NodeStore {
    private static final String PREFS = "veil22_store";
    private static final String KEY_NODES = "nodes_json";
    private static final String KEY_SELECTED = "selected_id";
    private static final String KEY_VPN_MODE = "vpn_mode";
    private static final String KEY_PORT = "listen_port";
    private static final String KEY_CONNS = "pool_conns";
    private static final String KEY_WIN_MB = "stream_win_mb";
    private static final String KEY_LAN = "allow_lan";

    public static final class Node {
        public String id;
        public String name;
        public String uri;
        public String server;
        public String sni;
        public String mode;
        public String cipher;
        public boolean pq;

        public static Node parseUri(String raw, String customName) {
            if (raw == null) return null;
            String trimmed = raw.trim();
            if (!trimmed.startsWith("veil22://")) return null;
            try {
                Uri u = Uri.parse(trimmed);
                String host = u.getHost();
                String user = u.getUserInfo();
                if (host == null || host.isEmpty() || user == null || user.isEmpty()) {
                    return null;
                }
                int port = u.getPort() > 0 ? u.getPort() : 443;
                Node n = new Node();
                n.id = UUID.randomUUID().toString();
                n.uri = trimmed;
                n.server = host + ":" + port;
                String mode = u.getQueryParameter("mode");
                n.mode = (mode != null && !mode.isEmpty()) ? mode : "phantom-tls";
                String sni = u.getQueryParameter("sni");
                n.sni = sni != null ? sni : "";
                String cipher = u.getQueryParameter("cipher");
                n.cipher = (cipher != null && !cipher.isEmpty()) ? cipher : "aes-256-gcm";
                String pq = u.getQueryParameter("pq");
                n.pq = !"0".equals(pq);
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

    private final SharedPreferences sp;

    public NodeStore(Context ctx) {
        this.sp = ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public List<Node> getNodes() {
        List<Node> list = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(sp.getString(KEY_NODES, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                list.add(Node.fromJson(arr.getJSONObject(i)));
            }
        } catch (Exception ignored) {
        }
        return list;
    }

    public void saveNodes(List<Node> nodes) {
        try {
            JSONArray arr = new JSONArray();
            for (Node n : nodes) arr.put(n.toJson());
            sp.edit().putString(KEY_NODES, arr.toString()).apply();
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

    public void deleteNode(String id) {
        List<Node> list = getNodes();
        list.removeIf(n -> n.id.equals(id));
        saveNodes(list);
        if (id.equals(getSelectedId())) {
            setSelectedId(list.isEmpty() ? "" : list.get(0).id);
        }
    }

    public String getSelectedId() {
        return sp.getString(KEY_SELECTED, "");
    }

    public void setSelectedId(String id) {
        sp.edit().putString(KEY_SELECTED, id != null ? id : "").apply();
    }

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

    public int getListenPort() { return sp.getInt(KEY_PORT, 10808); }
    public void setListenPort(int p) { sp.edit().putInt(KEY_PORT, Math.max(1024, Math.min(65535, p))).apply(); }

    public int getPoolConns() { return sp.getInt(KEY_CONNS, 2); }
    public void setPoolConns(int c) { sp.edit().putInt(KEY_CONNS, Math.max(1, Math.min(16, c))).apply(); }

    public int getStreamWinMB() { return sp.getInt(KEY_WIN_MB, 8); }
    public void setStreamWinMB(int m) { sp.edit().putInt(KEY_WIN_MB, Math.max(1, Math.min(32, m))).apply(); }

    public boolean isAllowLan() { return sp.getBoolean(KEY_LAN, false); }
    public void setAllowLan(boolean b) { sp.edit().putBoolean(KEY_LAN, b).apply(); }
}
