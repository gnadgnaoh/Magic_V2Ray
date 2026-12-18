package com.huskydg.magicv2ray;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.PowerManager;
import android.provider.Settings;

/** Asks (once) to exempt the app from battery optimisation so Doze does not stop the proxy. */
final class BatteryOpt {

    private static final String PREFS = "proxy_state";

    private BatteryOpt() {
    }

    private static final String[][] OEM_AUTOSTART_COMPONENTS = {
            // Xiaomi MIUI / HyperOS
            {"com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"},
            // OPPO ColorOS / Realme UI / OnePlus OxygenOS
            {"com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"},
            {"com.oplus.safecenter", "com.oplus.safecenter.permission.startup.StartupAppListActivity"},
            {"com.coloros.oppoguardelf", "com.coloros.powermanager.fuelgaue.PowerUsageModelActivity"},
            // vivo OriginOS / FuntouchOS / iQOO
            {"com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"},
            {"com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity"},
            // Huawei EMUI / HarmonyOS & Honor MagicOS
            {"com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"},
            {"com.hihonor.systemmanager", "com.hihonor.systemmanager.startupmgr.ui.StartupNormalAppListActivity"},
            // Samsung One UI
            {"com.samsung.android.lool", "com.samsung.android.sm.battery.ui.BatteryActivity"},
            // ASUS ROG / ZenUI
            {"com.asus.mobilemanager", "com.asus.mobilemanager.autostart.AutoStartActivity"}
    };

    static boolean isIgnoring(Context c) {
        try {
            PowerManager pm = (PowerManager) c.getSystemService(Context.POWER_SERVICE);
            return pm == null || pm.isIgnoringBatteryOptimizations(c.getPackageName());
        } catch (RuntimeException e) {
            return true;
        }
    }

    /** Resolves an OEM-specific Autostart / Background management screen when present on this ROM, else null. */
    static Intent oemAutostartIntent(Context c) {
        if (c == null) return null;
        PackageManager pm = c.getPackageManager();
        if (pm == null) return null;
        for (String[] pair : OEM_AUTOSTART_COMPONENTS) {
            try {
                Intent i = new Intent().setComponent(new ComponentName(pair[0], pair[1]));
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                if (pm.resolveActivity(i, 0) != null) return i;
            } catch (RuntimeException ignored) {
            }
        }
        return null;
    }

    /** Shows the system "allow to run in the background" dialog, only the first time. */
    static void askOnce(Activity a) {
        if (isIgnoring(a)) return;
        SharedPreferences p = a.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (p.getBoolean("asked_battery", false)) return;
        p.edit().putBoolean("asked_battery", true).apply();
        try {
            a.startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + a.getPackageName())));
        } catch (ActivityNotFoundException e) {
            try {
                a.startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (ActivityNotFoundException ignored) {
            }
        }
    }
}
