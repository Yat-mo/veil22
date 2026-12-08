package com.veil22.client;

import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Quick Settings Tile matching Bettbox ergonomics: one tap in the notification shade toggles Veil22.
 */
public class VeilTileService extends TileService {
    @Override
    public void onStartListening() {
        super.onStartListening();
        syncTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (VeilVpnService.running || VeilVpnService.starting) {
            startService(new Intent(this, VeilVpnService.class).setAction(VeilVpnService.ACTION_STOP));
            syncTile();
            return;
        }
        NodeStore store = new NodeStore(this);
        if (store.getSelectedNode() == null) {
            openApp();
            return;
        }
        boolean vpn = store.isVpnMode();
        if (vpn && VpnService.prepare(this) != null) {
            openApp();
            return;
        }
        Intent start = new Intent(this, VeilVpnService.class)
                .setAction(VeilVpnService.ACTION_START)
                .putExtra(VeilVpnService.EXTRA_VPN_MODE, vpn);
        startForegroundService(start);
        syncTile();
    }

    private void openApp() {
        Intent i = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            PendingIntent pi = PendingIntent.getActivity(this, 22, i,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            startActivityAndCollapse(pi);
        } else {
            //noinspection deprecation
            startActivityAndCollapse(i);
        }
    }

    private void syncTile() {
        Tile t = getQsTile();
        if (t == null) return;
        NodeStore store = new NodeStore(this);
        t.setLabel("Veil22");
        if (VeilVpnService.running) {
            t.setState(Tile.STATE_ACTIVE);
            if (Build.VERSION.SDK_INT >= 29) {
                t.setSubtitle(NodeStore.routeModeShort(store.getRouteMode()) + " · " + VeilVpnService.activeNodeName);
            }
        } else if (VeilVpnService.starting) {
            t.setState(Tile.STATE_ACTIVE);
            if (Build.VERSION.SDK_INT >= 29) t.setSubtitle("連線中…");
        } else {
            t.setState(Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= 29) t.setSubtitle("未連線");
        }
        t.updateTile();
    }
}
