package com.veil22.client;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.service.quicksettings.TileService;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

public class VeilVpnService extends VpnService {
    public static final String ACTION_START = "com.veil22.client.START";
    public static final String ACTION_STOP = "com.veil22.client.STOP";
    public static final String ACTION_REFRESH_NOTIF = "com.veil22.client.REFRESH_NOTIF";
    public static final String EXTRA_VPN_MODE = "vpn_mode";

    private static final String CHANNEL_ID = "veil22_tunnel";
    private static final int NOTIF_ID = 2201;

    // Lightweight volatile state read by MainActivity & VeilTileService.
    public static volatile boolean running = false;
    public static volatile boolean starting = false;
    public static volatile boolean activeVpnMode = false;
    public static volatile String activeNodeName = "";
    public static volatile String lastError = "";
    public static volatile int statsPort = 0;
    public static volatile String statsToken = "";
    public static final CopyOnWriteArrayList<String> logBuffer = new CopyOnWriteArrayList<>();

    private ParcelFileDescriptor vpnInterface;
    private java.lang.Process engineProc;
    private LocalServerSocket tunServer;

    private static void appendLog(String line) {
        if (line == null) return;
        line = line.trim();
        if (line.isEmpty() || line.contains("veil22://")) return; // never leak URI secrets
        logBuffer.add(line);
        while (logBuffer.size() > 120) {
            logBuffer.remove(0);
        }
    }

    public static void requestTileSync(Context ctx) {
        try {
            TileService.requestListeningState(ctx.getApplicationContext(),
                    new ComponentName(ctx.getApplicationContext(), VeilTileService.class));
        } catch (Exception ignored) {
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopEngine();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (intent != null && ACTION_REFRESH_NOTIF.equals(intent.getAction())) {
            if (running) {
                NodeStore st = new NodeStore(this);
                String rl = NodeStore.routeModeShort(st.getRouteMode());
                updateNotification((activeVpnMode ? "VPN " : "代理 :" + st.getListenPort() + " ")
                        + rl + " · " + activeNodeName);
                requestTileSync(this);
            }
            return START_STICKY;
        }
        boolean wantVpn = intent == null || intent.getBooleanExtra(EXTRA_VPN_MODE, true);
        startEngine(wantVpn);
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        stopEngine();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopEngine();
        super.onDestroy();
    }

    private void startEngine(boolean wantVpn) {
        stopEngine();
        starting = true;
        lastError = "";
        logBuffer.clear();
        requestTileSync(this);

        NodeStore store = new NodeStore(this);
        NodeStore.Node node = store.getSelectedNode();
        if (node == null || node.uri.isEmpty()) {
            starting = false;
            lastError = "請先匯入一個 veil22:// 節點";
            requestTileSync(this);
            stopSelf();
            return;
        }

        File bin = new File(getApplicationInfo().nativeLibraryDir, "libveil22.so");
        if (!bin.exists()) {
            starting = false;
            lastError = "找不到內嵌引擎 libveil22.so";
            requestTileSync(this);
            stopSelf();
            return;
        }

        // Capture system DNS BEFORE establishing VpnService so domain-based VPS hosts resolve cleanly.
        String bootstrapDns = discoverSystemDns();
        File rulesFile = store.writeRulesFile();

        activeNodeName = node.name;
        activeVpnMode = wantVpn;
        startForegroundCompat(buildNotification(
                (wantVpn ? "VPN 連線中：" : "本地代理啟動中：") + node.name));

        int port = store.getListenPort();
        String listenHost = store.isAllowLan() ? "0.0.0.0" : "127.0.0.1";
        int sPort = findFreePort();
        String token = randomHex(20);
        statsPort = sPort;
        statsToken = token;

        String tunSocketName = null;
        if (wantVpn) {
            try {
                Builder b = new Builder();
                b.setSession("Veil22 - " + node.name);
                b.setMtu(1500);
                b.addAddress("10.22.0.1", 24);
                b.addRoute("0.0.0.0", 0);
                b.addDnsServer("1.1.1.1");
                b.addDnsServer("8.8.8.8");
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    b.setMetered(false);
                }

                // Per-App Proxy (Bettbox access.dart style), ALWAYS excluding own UID to prevent loop!
                String selfPkg = getPackageName();
                String perMode = store.getPerAppMode();
                Set<String> perPkgs = store.getPerAppPackages();
                if ("only".equals(perMode) && !perPkgs.isEmpty()) {
                    int allowed = 0;
                    for (String pkg : perPkgs) {
                        if (selfPkg.equals(pkg)) continue;
                        try {
                            b.addAllowedApplication(pkg);
                            allowed++;
                        } catch (Exception ignored) {
                        }
                    }
                    if (allowed == 0) {
                        b.addDisallowedApplication(selfPkg);
                    }
                } else {
                    b.addDisallowedApplication(selfPkg);
                    if ("bypass".equals(perMode) && !perPkgs.isEmpty()) {
                        for (String pkg : perPkgs) {
                            if (selfPkg.equals(pkg)) continue;
                            try {
                                b.addDisallowedApplication(pkg);
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                vpnInterface = b.establish();
                if (vpnInterface == null) {
                    lastError = "未取得系統 VPN 權限";
                    stopEngine();
                    stopSelf();
                    return;
                }
                tunSocketName = "veil22_tun_" + Process.myPid() + "_" + System.nanoTime();
                final String sockName = tunSocketName;
                final FileDescriptor tunFd = vpnInterface.getFileDescriptor();
                tunServer = new LocalServerSocket(sockName);
                new Thread(() -> serveTunFd(tunServer, tunFd), "veil22-tun-fd").start();
            } catch (Exception e) {
                lastError = "建立 VPN TUN 失敗：" + e.getMessage();
                appendLog("[vpn-err] " + e.getMessage());
                stopEngine();
                stopSelf();
                return;
            }
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.add("client");
        cmd.add("-uri");
        cmd.add(node.uri);
        cmd.add("-l");
        cmd.add(listenHost + ":" + port);
        cmd.add("-conns");
        cmd.add(String.valueOf(store.getPoolConns()));
        cmd.add("-win-kb");
        cmd.add(String.valueOf(store.getStreamWinMB() * 1024));
        String routeMode = store.getRouteMode();
        cmd.add("-route");
        cmd.add(routeMode);
        if (rulesFile != null && rulesFile.exists()) {
            cmd.add("-rules");
            cmd.add(rulesFile.getAbsolutePath());
        }
        cmd.add("-stats");
        cmd.add("127.0.0.1:" + sPort);
        cmd.add("-token");
        cmd.add(token);
        if (!bootstrapDns.isEmpty()) {
            cmd.add("-dns");
            cmd.add(bootstrapDns);
        }
        if (tunSocketName != null) {
            cmd.add("-tun-socket");
            cmd.add("@" + tunSocketName);
            cmd.add("-tun-mtu");
            cmd.add("1500");
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            engineProc = pb.start();
            starting = false;
            running = true;
            String routeLabel = NodeStore.routeModeShort(routeMode);
            appendLog("已啟動 " + node.name + " (" + (wantVpn ? "VPN" : "代理 " + listenHost + ":" + port) + " · " + routeLabel + ")");
            updateNotification((wantVpn ? "VPN " : "代理 :" + port + " ") + routeLabel + " · " + node.name);
            requestTileSync(this);

            final java.lang.Process pRef = engineProc;
            new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(pRef.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        appendLog(line);
                    }
                } catch (Exception ignored) {
                }
                try {
                    int code = pRef.waitFor();
                    if (engineProc == pRef && running) {
                        lastError = "引擎已退出 (code " + code + ")";
                        running = false;
                        stopEngine();
                        stopSelf();
                    }
                } catch (InterruptedException ignored) {
                }
            }, "veil22-log").start();
        } catch (Exception e) {
            lastError = "啟動引擎失敗：" + e.getMessage();
            appendLog("[exec-err] " + e.getMessage());
            stopEngine();
            stopSelf();
        }
    }

    private void serveTunFd(LocalServerSocket server, FileDescriptor fd) {
        try {
            LocalSocket cli = server.accept();
            cli.setFileDescriptorsForSend(new FileDescriptor[]{fd});
            cli.getOutputStream().write(1);
            cli.getOutputStream().flush();
            cli.setSoTimeout(3000);
            try { cli.getInputStream().read(); } catch (Exception ignored) {}
            cli.close();
            server.close();
        } catch (Exception e) {
            if (running) {
                appendLog("[tun-fd-err] " + e.getMessage());
            }
        }
    }

    private void stopEngine() {
        starting = false;
        running = false;
        statsPort = 0;
        statsToken = "";

        if (tunServer != null) {
            try { tunServer.close(); } catch (Exception ignored) {}
            tunServer = null;
        }
        if (engineProc != null) {
            java.lang.Process p = engineProc;
            engineProc = null;
            try {
                p.destroy();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    if (!p.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        p.destroyForcibly();
                    }
                }
            } catch (Exception ignored) {
                try { p.destroyForcibly(); } catch (Exception ignored2) {}
            }
        }
        if (vpnInterface != null) {
            try { vpnInterface.close(); } catch (Exception ignored) {}
            vpnInterface = null;
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (Exception ignored) {
        }
        requestTileSync(this);
    }

    private String discoverSystemDns() {
        StringBuilder sb = new StringBuilder();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    LinkProperties lp = cm.getLinkProperties(active);
                    if (lp != null) {
                        for (InetAddress ia : lp.getDnsServers()) {
                            String host = ia.getHostAddress();
                            if (host != null && !ia.isLoopbackAddress() && !host.contains(":")) {
                                if (sb.length() > 0) sb.append(",");
                                sb.append(host).append(":53");
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        if (sb.length() > 0) sb.append(",");
        sb.append("223.5.5.5:53,119.29.29.29:53,1.1.1.1:53");
        return sb.toString();
    }

    private void ensureChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "Veil22 連線狀態", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("顯示 Veil22 加密隧道運行狀態");
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        ensureChannel();
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, VeilVpnService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Veil22")
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_tile)
                .setOngoing(true)
                .setContentIntent(openPi)
                .addAction(new Notification.Action.Builder(null, "斷開", stopPi).build())
                .build();
    }

    private void startForegroundCompat(Notification n) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIF_ID, buildNotification(text));
        }
    }

    private static int findFreePort() {
        try (ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return ss.getLocalPort();
        } catch (Exception e) {
            return 10819;
        }
    }

    private static String randomHex(int nBytes) {
        byte[] b = new byte[nBytes];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder(nBytes * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
