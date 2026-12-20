package com.huskydg.magicv2ray;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.PowerManager;
import android.os.Process;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Root mode only: keeps this app's process out of the low-memory killer by writing -1000 to
 * /proc/&lt;pid&gt;/oom_score_adj, so the "proxy active" notification (and the tile) survive.
 *
 * The activity manager rewrites oom_score_adj whenever the process changes state (foreground,
 * cached, ...), so the value is checked periodically while the screen is on and written again
 * only when it was changed back. Paused on ACTION_SCREEN_OFF for 0 wakeups during sleep.
 */
final class OomGuard {

    private static final int PROTECTED = -1000;
    private static final long PERIOD_S = 60;
    private static final int MAX_FAILS = 3;

    private static ScheduledExecutorService exec;
    private static ScheduledFuture<?> task;
    private static BroadcastReceiver screenReceiver;
    private static int fails;

    private OomGuard() {
    }

    /** Starts the watcher once per process; call again to retry after it gave up (no root yet). */
    static synchronized void start(Context ctx) {
        if (RunMode.isNonRoot(ctx)) return;
        fails = 0;
        final Context app = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (exec == null) {
            exec = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "mv-oom-guard");
                t.setDaemon(true);
                return t;
            });
        }
        if (screenReceiver == null) {
            screenReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent == null ? null : intent.getAction();
                    synchronized (OomGuard.class) {
                        if (Intent.ACTION_SCREEN_OFF.equals(action)) {
                            pauseLocked();
                        } else if (Intent.ACTION_SCREEN_ON.equals(action) || Intent.ACTION_USER_PRESENT.equals(action)) {
                            scheduleLocked(app);
                        }
                    }
                }
            };
            IntentFilter filter = new IntentFilter();
            filter.addAction(Intent.ACTION_SCREEN_OFF);
            filter.addAction(Intent.ACTION_SCREEN_ON);
            filter.addAction(Intent.ACTION_USER_PRESENT);
            if (Build.VERSION.SDK_INT >= 33) {
                app.registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                app.registerReceiver(screenReceiver, filter);
            }
        }
        scheduleLocked(app);
    }

    private static void scheduleLocked(Context app) {
        if (exec == null || task != null) return;
        PowerManager pm = (PowerManager) app.getSystemService(Context.POWER_SERVICE);
        if (pm != null && !pm.isInteractive()) return;
        task = exec.scheduleWithFixedDelay(() -> tick(app), 0, PERIOD_S, TimeUnit.SECONDS);
    }

    private static void pauseLocked() {
        if (task != null) {
            task.cancel(false);
            task = null;
        }
    }

    private static void tick(Context app) {
        try {
            if (RunMode.isNonRoot(app) || failsExceeded()) return;
            int pid = Process.myPid();
            if (current(pid) == PROTECTED) {
                resetFails();
                return;
            }
            RootShell.init(app);
            RootShell.Result r = RootShell.run("echo " + PROTECTED + " > /proc/" + pid + "/oom_score_adj", 10_000);
            if (r.ok() && current(pid) == PROTECTED) resetFails();
            else addFail();
        } catch (RuntimeException ignored) {
        }
    }

    private static int current(int pid) {
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/" + pid + "/oom_score_adj"))) {
            String l = br.readLine();
            return l == null ? Integer.MIN_VALUE : Integer.parseInt(l.trim());
        } catch (IOException | NumberFormatException e) {
            return Integer.MIN_VALUE;
        }
    }

    private static synchronized boolean failsExceeded() {
        return fails >= MAX_FAILS;
    }

    private static synchronized void resetFails() {
        fails = 0;
    }

    private static synchronized void addFail() {
        fails++;
    }
}
