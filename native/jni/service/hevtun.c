/* Root engine "tun2socks": routes traffic into xraytun0 with the same policy-routing and firewall rules as the
 * "tun" engine, while hev-socks5-tunnel (C / lwIP, multi-queue) reads xraytun0 and forwards TCP/UDP to xray's
 * flow-metadata SOCKS inbound (TUN_ADDR:BPF_SOCKS_PORT, account "__asterisk_flow_v1"). */
#include "service.h"
#include "privdrop.h"
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEVTUN_CONFIG RUN_DIR "/hevtun.yml"

static char g_token[33];
static int  g_mtu;
static bool g_ipv6;
static volatile int g_stopping;

static void bin_path(char *out, size_t n)
{
    snprintf(out, n, "%s/bin/hev-socks5-tunnel", g_moddir);
}

static bool write_config(const char *token, int mtu, bool ipv6)
{
    FILE *f = fopen(HEVTUN_CONFIG, "we");
    if (!f) return false;
    fchmod(fileno(f), 0600);
    fprintf(f,
            "tunnel:\n"
            "  name: '%s'\n"
            "  mtu: %d\n"
            "  multi-queue: true\n"
            "  ipv4: '198.18.0.1'\n",
            TUN_NAME, mtu);
    if (ipv6) fprintf(f, "  ipv6: 'fdfe:dcba:9876::1'\n");
    fprintf(f,
            "\n"
            "socks5:\n"
            "  port: %d\n"
            "  address: '%s'\n"
            "  udp: 'udp'\n"
            "  username: '__asterisk_flow_v1'\n"
            "  password: '%s'\n"
            "  tcp-fastopen: true\n"
            "\n"
            "misc:\n"
            "  tcp-read-write-timeout: 300000\n"
            "  udp-read-write-timeout: 60000\n"
            "  log-level: warn\n",
            BPF_SOCKS_PORT, TUN_ADDR, token);
    return fclose(f) == 0;
}

static void hevtun_exited(pid_t pid, int st)
{
    if (!g_stopping) log_msg("hev-socks5-tunnel pid %d exited unexpectedly (status %d): restart the engine", (int)pid, st);
    notify_app_state();
}

void hevtun_stop(void)
{
    pid_t pid = proc_pid("hevtun");
    g_stopping = 1;
    if (pid > 1 && proc_running("hevtun")) {
        kill(pid, SIGTERM);
        if (!proc_wait_gone(pid, 3000)) {
            kill(pid, SIGKILL);
            proc_wait_gone(pid, 1000);
        }
    }
    proc_untrack("hevtun");
    unlink(HEVTUN_CONFIG);
    g_token[0] = 0;
    g_mtu = 0;
    g_ipv6 = false;
}

bool hevtun_running_with(const char *token, int mtu, bool ipv6)
{
    return proc_running("hevtun") && if_nametoindex(TUN_NAME) != 0 &&
           !strcmp(token, g_token) && g_mtu == mtu && g_ipv6 == ipv6;
}

int hevtun_start(const char *token, int mtu, bool ipv6)
{
    char bin[300];
    bin_path(bin, sizeof bin);
    hevtun_stop();
    if (access(bin, X_OK) != 0) {
        log_msg("tun2socks: missing executable %s (%s)", bin, strerror(errno));
        return -1;
    }
    if (!write_config(token, mtu, ipv6)) {
        log_msg("tun2socks: cannot write %s", HEVTUN_CONFIG);
        return -1;
    }

    /* Wait briefly if a previous TUN holder is still releasing TUN_NAME in the kernel. */
    for (int i = 0; i < 15 && if_nametoindex(TUN_NAME) != 0; i++) u_msleep(100);

    pid_t pid = fork();
    if (pid < 0) {
        log_msg("tun2socks: fork failed: %s", strerror(errno));
        unlink(HEVTUN_CONFIG);
        return -1;
    }
    if (pid == 0) {
        setsid();
        (void)mv_oom_protect(0);
        if (log_fd() >= 0) { dup2(log_fd(), 1); dup2(log_fd(), 2); }
        char *argv[] = { bin, HEVTUN_CONFIG, NULL };
        execv(bin, argv);
        _exit(127);
    }

    g_stopping = 0;
    if (proc_track_pid(pid, "hevtun", hevtun_exited) != 0) {
        kill(pid, SIGKILL);
        unlink(HEVTUN_CONFIG);
        return -1;
    }

    for (int i = 0; i < 30; i++) {
        if (!proc_running("hevtun")) break;
        if (if_nametoindex(TUN_NAME) != 0) {
            u_msleep(100);
            if (!proc_running("hevtun")) break;
            snprintf(g_token, sizeof g_token, "%s", token);
            g_mtu = mtu;
            g_ipv6 = ipv6;
            log_msg("hev-socks5-tunnel (tun=%s, mtu=%d) started with pid %d", TUN_NAME, mtu, (int)pid);
            return 0;
        }
        u_msleep(100);
    }

    log_msg("hev-socks5-tunnel did not bring up %s", TUN_NAME);
    hevtun_stop();
    return -1;
}
