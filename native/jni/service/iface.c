/* Interface + policy-routing helpers and the route-event monitor
 * (service.sh sections 4 and 6: monitor_net_interfaces). */
#include "service.h"
#include "netlink.h"
#include "privdrop.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/inet_diag.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef NETLINK_SOCK_DIAG
#define NETLINK_SOCK_DIAG 4
#endif
#ifndef SOCK_DESTROY
#define SOCK_DESTROY 21
#endif
#ifndef IFA_F_DADFAILED
#define IFA_F_DADFAILED 0x08
#endif

static worker_t g_mon;

int read_table_index(const char *iface)
{
    FILE *f = fopen(RT_TABLES_PATH, "r");
    char name[128]; int idx, found = -1;
    if (!f || !iface || !*iface) { if (f) fclose(f); return -1; }
    while (fscanf(f, "%d %127s", &idx, name) == 2)
        if (!strcmp(name, iface)) { found = idx; break; }
    fclose(f);
    return found;
}

static bool table_name(int id, char *out, size_t cap)
{
    FILE *f = fopen(RT_TABLES_PATH, "r");
    char name[128]; int idx;
    if (f) {
        while (fscanf(f, "%d %127s", &idx, name) == 2)
            if (idx == id) { fclose(f); snprintf(out, cap, "%s", name); return true; }
        fclose(f);
    }
    const char *d = id == 254 ? "main" : id == 255 ? "local" : id == 253 ? "default" : NULL;
    if (!d) return false;
    snprintf(out, cap, "%s", d);
    return true;
}

/* log a failure reason only when it changes (called from timers and every network event) */
static char g_why[128];
static void why(const char *fmt, ...)
{
    char b[128]; va_list ap;
    va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    if (strcmp(b, g_why)) { snprintf(g_why, sizeof g_why, "%s", b); log_msg("%s", b); }
}

/* netd names each network's routing table after its interface (rt_tables) and numbers it
 * 1000 + ifindex. rt_tables can be missing or mid-rewrite while netd reconfigures, so fall
 * back to the numbering instead of giving up. */
static bool iface_for_table(int tbl, char *out, size_t cap)
{
    if (table_name(tbl, out, cap)) return true;
    char n[IF_NAMESIZE];
    if (tbl > 1000 && if_indextoname((unsigned)(tbl - 1000), n)) { snprintf(out, cap, "%s", n); return true; }
    return false;
}

/* routing table netd uses for an interface */
int table_for_iface(const char *iface)
{
    int idx = read_table_index(iface);
    if (idx >= 0) return idx;
    unsigned ix = iface ? if_nametoindex(iface) : 0;
    return ix ? (int)(1000 + ix) : -1;
}

int get_active_interface(char *out, size_t cap)
{
    int tbl = nl_default_table();
    if (tbl < 0) { why("active interface: no default-network rule found"); return -1; }
    if (!iface_for_table(tbl, out, cap)) { why("active interface: routing table %d has no interface name", tbl); return -1; }
    g_why[0] = 0;
    return 0;
}

/* ---- xray's egress: `ip rule pref RULE_PRIORITY uidrange MV_XRAY_UID lookup <table of the upstream>` ----
 * xray has no fwmark any more: it runs as MV_XRAY_UID and is RETURNed first in XRAY_MARK. A VPN's uidrange rule
 * covers that uid too, so the rule below is ALWAYS installed (settings "upstreamIface": auto = the physical network
 * Android reports, or a pinned interface name); at pref 1000 it comes before every VPN rule. */

/* rules of builds that ran xray as MV_XRAY_LEGACY_UID: drop them on upgrade without a reboot */
static void remove_legacy_uid_rules(void)
{
    static const uint32_t prefs[] = { RULE_PRIORITY, RULE_BACKUP_PRIORITY };
    for (int i = 0; i < 2; i++) {
        nl_rule r4 = NL_RULE(AF_INET), r6 = NL_RULE(AF_INET6);
        r4.has_uid = r6.has_uid = true;
        r4.uid_lo = r4.uid_hi = r6.uid_lo = r6.uid_hi = MV_XRAY_LEGACY_UID;
        r4.pref = r6.pref = prefs[i];
        nl_rule_del_all(&r4); nl_rule_del_all(&r6);
    }
}

void remove_uid_rule(void)
{
    remove_legacy_uid_rules();
    nl_rule r4 = NL_RULE(AF_INET), r6 = NL_RULE(AF_INET6);
    r4.has_uid = r6.has_uid = true; r4.uid_lo = r4.uid_hi = r6.uid_lo = r6.uid_hi = MV_XRAY_UID;
    r4.pref = r6.pref = RULE_PRIORITY;
    nl_rule_del_all(&r4); nl_rule_del_all(&r6);
    /* upgrade without reboot: the old fwmark 255 rule of previous builds (same pref) */
    nl_rule o4 = NL_RULE(AF_INET), o6 = NL_RULE(AF_INET6);
    o4.has_mark = o6.has_mark = true; o4.mark = o6.mark = 255; o4.pref = o6.pref = RULE_PRIORITY;
    nl_rule_del_all(&o4); nl_rule_del_all(&o6);
}

static bool uid_rule_present(int fam, int table)
{
    return nl_uid_rule_exists(fam, RULE_PRIORITY, MV_XRAY_UID, table);
}

/* No physical network: `uidrange MV_XRAY_UID unreachable` at the same pref, so xray's sockets fail at once with
 * ENETUNREACH instead of leaking into a VPN's table or a stale one. Replaced as soon as a network is found. */
static int apply_uid_unreachable(void)
{
    if (uid_rule_present(AF_INET, NL_TABLE_UNREACH) && uid_rule_present(AF_INET6, NL_TABLE_UNREACH)) return 0;
    remove_uid_rule();
    nl_rule r4 = NL_RULE(AF_INET), r6 = NL_RULE(AF_INET6);
    r4.has_uid = r6.has_uid = true; r4.uid_lo = r4.uid_hi = r6.uid_lo = r6.uid_hi = MV_XRAY_UID;
    r4.pref = r6.pref = RULE_PRIORITY; r4.action = r6.action = FR_ACT_UNREACHABLE;
    int a4 = nl_rule_add(&r4), a6 = nl_rule_add(&r6);
    if (a4 < 0 && a4 != -EEXIST) log_msg("uid rule v4 (unreachable) add failed: %s", strerror(-a4));
    if (a6 < 0 && a6 != -EEXIST) log_msg("uid rule v6 (unreachable) add failed: %s", strerror(-a6));
    if (!uid_rule_present(AF_INET, NL_TABLE_UNREACH)) { log_msg("uid %u unreachable rule NOT present in kernel after add", (unsigned)MV_XRAY_UID); return -1; }
    log_msg("no network: uid %u -> unreachable", (unsigned)MV_XRAY_UID);
    return 0;
}

/* iface == NULL / "" : no physical network at all -> unreachable rule. Returns 0 when the wanted state holds. */
int apply_uid_rule(const char *iface)
{
    if (!iface || !*iface) return apply_uid_unreachable();
    /* Never point the rule at our own TUN: that would loop xray's egress. */
    if (!strcmp(iface, TUN_NAME)) { log_msg("ignoring %s as upstream interface", TUN_NAME); return -1; }
    int idx = table_for_iface(iface);
    if (idx < 0) { log_msg("no routing table for interface %s; uid rule not applied", iface); return -1; }
    remove_uid_rule();
    nl_rule r4 = NL_RULE(AF_INET), r6 = NL_RULE(AF_INET6);
    r4.has_uid = r6.has_uid = true; r4.uid_lo = r4.uid_hi = r6.uid_lo = r6.uid_hi = MV_XRAY_UID;
    r4.table = r6.table = idx; r4.pref = r6.pref = RULE_PRIORITY;
    int a4 = nl_rule_add(&r4), a6 = nl_rule_add(&r6);
    if (a4 < 0 && a4 != -EEXIST) log_msg("uid rule v4 (pref %d uid %u -> table %d) add failed: %s", RULE_PRIORITY, (unsigned)MV_XRAY_UID, idx, strerror(-a4));
    if (a6 < 0 && a6 != -EEXIST) log_msg("uid rule v6 (pref %d uid %u -> table %d) add failed: %s", RULE_PRIORITY, (unsigned)MV_XRAY_UID, idx, strerror(-a6));
    /* Trust the kernel, not the return code: only claim success when the rule is really there. */
    if (!uid_rule_present(AF_INET, idx)) {
        log_msg("uid %u -> table %d (%s): rule NOT present in kernel after add", (unsigned)MV_XRAY_UID, idx, iface);
        return -1;
    }
    log_msg("applied uid %u -> table %d (%s)", (unsigned)MV_XRAY_UID, idx, iface);
    return 0;
}

/* ---- upstream detection when netd has no default network (yet) -------------------------
 * Wi-Fi off -> mobile: netd drops the "fwmark 0x0/0xffff iif lo lookup <wlan>" default rule
 * at once, but the mobile network only becomes the default a while later (it is often still
 * unvalidated, and the validation probes themselves go through our tun -> xray -> mark 0xff).
 * With the default rule missing the mark rule used to stay on the dead Wi-Fi table, xray had
 * no route out, the system saw a data stall and reset the radio (data + calls gone until
 * airplane mode). So when there is no default rule, pick the best network netd has already
 * set up: one with an "implicit select" rule (pref 23000, i.e. a normal unrestricted network;
 * IMS/MMS networks have none) whose table really holds a default route. */
#define NETD_IMPLICIT_PREF 23000

static bool is_mobile_name(const char *n)
{
    if (!strncmp(n, "v4-", 3)) n += 3;
    return !strncmp(n, "rmnet", 5) || !strncmp(n, "r_rmnet", 7) ||
           !strncmp(n, "ccmni", 5) || !strncmp(n, "ccemni", 6) || !strncmp(n, "cc2mni", 6) ||
           !strncmp(n, "pdp", 3)   || !strncmp(n, "wwan", 4)   || !strncmp(n, "seth", 4) ||
           !strncmp(n, "usb_rmnet", 9);
}

static bool is_iface_up(const char *n)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return true;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%.*s", (int)sizeof ifr.ifr_name - 1, n);
    bool up = ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP) != 0;
    close(s);
    return up;
}

static bool table_usable(int tbl)
{
    return tbl > 0 && (nl_table_has_default(AF_INET, (uint32_t)tbl) || nl_table_has_default(AF_INET6, (uint32_t)tbl));
}

static int fallback_upstream(char *out, size_t cap)
{
    struct if_nameindex *ni = if_nameindex();
    char mobile[IF_NAMESIZE] = "", other[IF_NAMESIZE] = "";
    if (!ni) return -1;
    nl_deftbl dt;
    nl_deftbl_load(&dt);                       /* one route dump instead of two per interface */
    for (struct if_nameindex *i = ni; i->if_index && i->if_name; i++) {
        const char *n = i->if_name;
        if (!strcmp(n, "lo") || !strcmp(n, TUN_NAME) || !strncmp(n, "dummy", 5) || !strncmp(n, "tun", 3)) continue;
        int tbl = table_for_iface(n);
        if (tbl <= 0 || !nl_deftbl_has(&dt, (uint32_t)tbl)) continue;
        if (!is_iface_up(n)) continue;
        if (!nl_rule_exists(AF_INET, NETD_IMPLICIT_PREF, false, 0, tbl)) continue;
        if (is_mobile_name(n)) { if (!mobile[0]) snprintf(mobile, sizeof mobile, "%s", n); }
        else if (!other[0]) snprintf(other, sizeof other, "%s", n);
    }
    if_freenameindex(ni);
    const char *pick = other[0] ? other : mobile;
    if (!pick[0]) return -1;
    snprintf(out, cap, "%s", pick);
    return 0;
}

/* ---- "auto": always pin xray to the physical network Android itself reports ----
 * (this is what the former "Auto (Workaround)" did; it is now the only auto mode). Covers ROMs / VPN setups where
 * netd's default rule is missing or misleading, and keeps xray off every VPN's uidrange. app_process takes about a
 * second, so it runs outside g_lock and the answer is cached. */
static pthread_mutex_t g_real_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_real[IF_NAMESIZE];
static int64_t g_real_at;

/* "auto_workaround" is the value of the removed option: it means auto now */
static bool want_is_auto(const char *want)
{
    return !want[0] || !strcmp(want, "auto") || !strcmp(want, "auto_workaround");
}

static bool is_auto_mode(void)
{
    char want[64];
    settings_query("upstreamIface", want, sizeof want);
    return want_is_auto(want);
}

void real_iface_refresh(void)
{
    char apk[512], res[64] = "";
    char act[64];
    /* a pinned interface only needs Java for the backup rule, once netd offers nothing */
    if (!is_auto_mode() && (get_active_interface(act, sizeof act) == 0 || fallback_upstream(act, sizeof act) == 0)) return;
    bool ok = find_apk(apk, sizeof apk) &&
              run_app_main(apk, "com.huskydg.magicv2ray.GetRealInterface", NULL, NULL, 8000, res, sizeof res);
    u_trim(res);
    if (!ok) log_msg("auto: GetRealInterface failed");
    if (strlen(res) >= IF_NAMESIZE || !strncmp(res, "tun", 3) || !strcmp(res, TUN_NAME) || !if_nametoindex(res)) res[0] = 0;
    pthread_mutex_lock(&g_real_mu);
    snprintf(g_real, sizeof g_real, "%.*s", (int)sizeof g_real - 1, res);
    g_real_at = u_mono_ms();
    pthread_mutex_unlock(&g_real_mu);
}

/* cached answer if it still has a default route, else the best network netd has set up */
static int auto_upstream(char *out, size_t cap)
{
    pthread_mutex_lock(&g_real_mu);
    snprintf(out, cap, "%s", g_real);
    pthread_mutex_unlock(&g_real_mu);
    if (out[0] && table_usable(table_for_iface(out))) { g_why[0] = 0; return 0; }
    out[0] = 0;
    if (fallback_upstream(out, cap) < 0) return -1;
    char m[96]; snprintf(m, sizeof m, "no usable interface from Android, using %s from netd's tables", out);
    why("%s", m);
    return 0;
}

/* refresh on network events; on idle ticks only when empty (5 s) or old (60 s) */
static void real_iface_poll(bool event)
{
    pthread_mutex_lock(&g_real_mu);
    int64_t age = u_mono_ms() - g_real_at;
    bool stale = event || !g_real_at || age > (g_real[0] ? 60000 : 5000);
    pthread_mutex_unlock(&g_real_mu);
    if (stale) real_iface_refresh();
}

/* ---- backup rule: only reached when nothing before it routed xray (netd's default rule missing) ---- */
static nl_rule backup_rule(int fam)
{
    nl_rule r = NL_RULE(fam);
    r.has_uid = true; r.uid_lo = r.uid_hi = MV_XRAY_UID;
    r.pref = RULE_BACKUP_PRIORITY;
    return r;
}

void remove_backup_rule(void)
{
    remove_legacy_uid_rules();
    nl_rule r4 = backup_rule(AF_INET), r6 = backup_rule(AF_INET6);
    nl_rule_del_all(&r4); nl_rule_del_all(&r6);
}

/* default network, else what netd or Java still knows. With no answer the old rule is kept. */
static void apply_backup_rule(void)
{
    char ifn[64] = "";
    if (get_active_interface(ifn, sizeof ifn) < 0 && auto_upstream(ifn, sizeof ifn) < 0) return;
    int idx = !strcmp(ifn, TUN_NAME) ? -1 : table_for_iface(ifn);
    if (idx < 0) return;
    int fams[] = { AF_INET, AF_INET6 };
    for (int i = 0; i < 2; i++) {
        if (nl_uid_rule_exists(fams[i], RULE_BACKUP_PRIORITY, MV_XRAY_UID, idx)) continue;
        nl_rule r = backup_rule(fams[i]);
        nl_rule_del_all(&r);
        r.table = idx;
        int rc = nl_rule_add(&r);
        if (rc < 0 && rc != -EEXIST) log_msg("backup uid rule (table %d) add failed: %s", idx, strerror(-rc));
        else log_msg("backup rule: pref %d uid %u -> %s", RULE_BACKUP_PRIORITY, (unsigned)MV_XRAY_UID, ifn);
    }
}

int get_upstream_interface(char *out, size_t cap);

/* Interface xray's sockets leave through: the pinned one when the uid rule is installed (read from the kernel,
 * so it is what traffic really does), else the default network. */
int get_routed_interface(char *out, size_t cap)
{
    int tbl = nl_uid_rule_table(AF_INET, RULE_PRIORITY, MV_XRAY_UID);
    if (tbl >= 0 && iface_for_table(tbl, out, cap) && if_nametoindex(out)) return 0;
    if (get_upstream_interface(out, cap) == 0 && if_nametoindex(out)) return 0;
    out[0] = 0;
    return -1;
}

/* `xhuskydg_helper service --netinfo` */
void print_netinfo(void)
{
    char ifn[64] = "", v4[INET_ADDRSTRLEN] = "", v6[1024] = "";
    if (get_routed_interface(ifn, sizeof ifn) < 0) {
        printf("interface=none\nipv4=0.0.0.0\nipv6=::\n");
        return;
    }
    if (!nl_addr_first_v4(ifn, v4, sizeof v4)) snprintf(v4, sizeof v4, "0.0.0.0");
    if (nl_addr_list_v6(ifn, v6, sizeof v6) == 0) snprintf(v6, sizeof v6, "::");
    printf("interface=%s\nipv4=%s\nipv6=%s\n", ifn, v4, v6);
}

/* "upstreamIface": auto/absent = the physical network Android reports; a name pins it, falling back to auto when
 * that interface has no table right now. */
static char g_upstream_warned[64];
int get_upstream_interface(char *out, size_t cap)
{
    char want[64];
    settings_query("upstreamIface", want, sizeof want);
    if (want_is_auto(want)) { g_upstream_warned[0] = 0; return auto_upstream(out, cap); }
    for (const char *p = want; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '.' || *p == '-')) {
            if (strcmp(g_upstream_warned, want)) log_msg("upstream interface: invalid name, using auto");
            snprintf(g_upstream_warned, sizeof g_upstream_warned, "%s", want);
            return auto_upstream(out, cap);
        }
    char p[160]; snprintf(p, sizeof p, "/sys/class/net/%s", want);
    if (strcmp(want, TUN_NAME) && access(p, F_OK) == 0 && is_iface_up(want) && table_for_iface(want) >= 0) {
        g_upstream_warned[0] = 0;
        snprintf(out, cap, "%s", want);
        return 0;
    }
    if (strcmp(g_upstream_warned, want)) log_msg("upstream interface %s unavailable, falling back to auto", want);
    snprintf(g_upstream_warned, sizeof g_upstream_warned, "%s", want);
    return auto_upstream(out, cap);
}

/* Interface the uid rule must point at: the pinned one, otherwise (auto, or a pinned name that is not usable) the
 * physical network Android reports, else the best network netd already set up (Wi-Fi -> mobile handover, see
 * fallback_upstream). The rule is always installed; -1 only when there is no network at all. */
static int rule_target(char *out, size_t cap)
{
    char want[64];
    out[0] = 0;
    settings_query("upstreamIface", want, sizeof want);
    if (!want_is_auto(want)) {                       /* pinned */
        int r = get_upstream_interface(out, cap);
        if (r == 0 && !strcmp(out, want)) return 0;  /* pinned and usable */
        out[0] = 0;                                  /* invalid / unavailable: auto below */
    }
    return auto_upstream(out, cap);
}

int refresh_uid_rule(void)
{
    apply_backup_rule();
    char up[64];
    if (rule_target(up, sizeof up) < 0) up[0] = 0;   /* no network: unreachable */
    return apply_uid_rule(up);
}

/* ---------------------------------------------------------------- monitor */

static void write_addr_info(const char *iface)
{
    char *t = nl_addr_show(iface);
    if (t) { u_write(ADDR_INFO_FILE, t); free(t); }
}

/* set while the uid rule could not be applied: re-check quickly */
static bool g_retry_fast;

static void on_event_inner(char *cur_act, char *cur_up, size_t cap)
{
    g_retry_fast = false;
    char new_act[64] = "", new_up[64] = "";
    if (get_active_interface(new_act, sizeof new_act) < 0) new_act[0] = 0;
    if (rule_target(new_up, sizeof new_up) < 0) new_up[0] = 0;   /* "" = no uid rule needed / no network */
    if (is_auto_mode() && new_up[0]) snprintf(new_act, sizeof new_act, "%s", new_up);

    if (!strcmp(new_act, cur_act) && !strcmp(new_up, cur_up)) {
        /* netd/IpClient may have flushed addresses during a reconnect */
        ula_apply(cur_act);
        /* the monitor also wakes on rule events: if something removed our uid rule, put it back */
        int idx = cur_up[0] ? table_for_iface(cur_up) : NL_TABLE_UNREACH;
        if (idx != -1 && !uid_rule_present(AF_INET, idx)) {
            log_msg("uid %u rule vanished, re-applying for %s", (unsigned)MV_XRAY_UID, cur_up[0] ? cur_up : "unreachable");
            apply_uid_rule(cur_up);
        }
        return;
    }
    if (!new_act[0] && !new_up[0]) {
        log_msg("network interface disconnected");
        cur_act[0] = cur_up[0] = 0;
        g_retry_fast = true;
        unlink(ADDR_INFO_FILE);
        apply_uid_rule("");
        return;
    }
    if (strcmp(new_up, cur_up)) {
        log_msg("upstream interface changed: %s -> %s", cur_up[0] ? cur_up : "none", new_up[0] ? new_up : "none");
        if (apply_uid_rule(new_up) == 0) snprintf(cur_up, cap, "%s", new_up);
        else g_retry_fast = true;                    /* table not published yet: try again in 2 s */
    }
    if (strcmp(new_act, cur_act)) {
        log_msg("network interface changed: %s -> %s", cur_act[0] ? cur_act : "none", new_act[0] ? new_act : "none");
        snprintf(cur_act, cap, "%s", new_act);
        ip_hunt_reset();
        if (new_act[0]) { ula_apply(new_act); write_addr_info(new_act); check_ip_hunter(new_act); }
        else unlink(ADDR_INFO_FILE);
    } else ula_apply(cur_act);
}

static int destroy_stale_xray_sockets(void);

/* Track active interface + primary IPv4 so handovers (Wi-Fi <-> Mobile, or Wi-Fi A -> Wi-Fi B on wlan0)
 * immediately invalidate the C-side sysdns cache and reset stale outbound TCP sockets via SOCK_DESTROY
 * without restarting xray-core (localdns and gateway.local are now dynamic). */
static char g_last_act_if[64];
static char g_last_act_v4[INET_ADDRSTRLEN];
static bool g_last_act_init;

static void on_event(char *cur_act, char *cur_up, size_t cap)
{
    on_event_inner(cur_act, cur_up, cap);
    apply_backup_rule();

    char cur_v4[INET_ADDRSTRLEN] = "";
    if (cur_act[0] && !nl_addr_first_v4(cur_act, cur_v4, sizeof cur_v4)) cur_v4[0] = 0;
    if (!g_last_act_init) {
        snprintf(g_last_act_if, sizeof g_last_act_if, "%s", cur_act);
        snprintf(g_last_act_v4, sizeof g_last_act_v4, "%s", cur_v4);
        g_last_act_init = true;
        return;
    }
    if (strcmp(cur_act, g_last_act_if) != 0 || strcmp(cur_v4, g_last_act_v4) != 0) {
        snprintf(g_last_act_if, sizeof g_last_act_if, "%s", cur_act);
        snprintf(g_last_act_v4, sizeof g_last_act_v4, "%s", cur_v4);
        sysdns_invalidate_cache();
        if (cur_act[0] && proc_running("xray")) {
            int k = destroy_stale_xray_sockets();
            if (k > 0) log_msg("network handover (%s %s): reset %d stale outbound TCP sockets",
                               cur_act, cur_v4[0] ? cur_v4 : "no-v4", k);
        }
    }
}

/* 64-slot address state cache so periodic IPv6 Router Advertisement lifetime refreshes
 * (RTM_NEWADDR with identical address/prefix/flags) are dropped in O(1) without entering
 * the 1000 ms debounce loop or waking Netlink/Java helpers. */
#define RA_CACHE_SLOTS 64
typedef struct {
    unsigned ifindex;
    uint8_t fam, plen;
    uint32_t state_flags;
    uint8_t addr[16];
    bool used;
} ra_slot_t;
static ra_slot_t g_ra_tbl[RA_CACHE_SLOTS];
static unsigned g_ra_evict;

static bool ra_addr_changed(const struct nlmsghdr *h)
{
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return true;
    const struct ifaddrmsg *ifa = NLMSG_DATA(h);
    int alen = ifa->ifa_family == AF_INET ? 4 : (ifa->ifa_family == AF_INET6 ? 16 : 0);
    if (!alen) return true;

    struct rtattr *tb[IFA_MAX + 1];
    memset(tb, 0, sizeof tb);
    int rem = (int)IFA_PAYLOAD(h);
    for (struct rtattr *a = IFA_RTA(ifa); RTA_OK(a, rem); a = RTA_NEXT(a, rem))
        if (a->rta_type <= IFA_MAX) tb[a->rta_type] = a;

    struct rtattr *pa = tb[IFA_LOCAL] ? tb[IFA_LOCAL] : tb[IFA_ADDRESS];
    if (!pa || (int)RTA_PAYLOAD(pa) < alen) return true;

    uint8_t key_addr[16] = {0};
    memcpy(key_addr, RTA_DATA(pa), (size_t)alen);
    uint32_t fl = tb[IFA_FLAGS] ? *(uint32_t *)RTA_DATA(tb[IFA_FLAGS]) : ifa->ifa_flags;
    uint32_t st = fl & (IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_TEMPORARY);

    int free_idx = -1;
    for (int i = 0; i < RA_CACHE_SLOTS; i++) {
        if (!g_ra_tbl[i].used) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (g_ra_tbl[i].ifindex == ifa->ifa_index &&
            g_ra_tbl[i].fam == ifa->ifa_family &&
            g_ra_tbl[i].plen == ifa->ifa_prefixlen &&
            memcmp(g_ra_tbl[i].addr, key_addr, 16) == 0) {
            if (h->nlmsg_type == RTM_DELADDR) {
                g_ra_tbl[i].used = false;
                return true;
            }
            if (g_ra_tbl[i].state_flags == st) return false; /* pure valid_lft/preferred_lft refresh */
            g_ra_tbl[i].state_flags = st;
            return true;
        }
    }
    if (h->nlmsg_type == RTM_DELADDR) return true;
    int slot = free_idx >= 0 ? free_idx : (int)(g_ra_evict++ % RA_CACHE_SLOTS);
    g_ra_tbl[slot].ifindex = ifa->ifa_index;
    g_ra_tbl[slot].fam = ifa->ifa_family;
    g_ra_tbl[slot].plen = ifa->ifa_prefixlen;
    g_ra_tbl[slot].state_flags = st;
    memcpy(g_ra_tbl[slot].addr, key_addr, 16);
    g_ra_tbl[slot].used = true;
    return true;
}

/* CLOCK_BOOTTIME minus CLOCK_MONOTONIC equals cumulative time spent in deep kernel suspend (Doze). */
static int64_t suspend_gap_ms(void)
{
    struct timespec bt = {0, 0}, mt = {0, 0};
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &bt) != 0) return 0;
#else
    return 0;
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &mt) != 0) return 0;
    int64_t b = (int64_t)bt.tv_sec * 1000 + bt.tv_nsec / 1000000;
    int64_t m = (int64_t)mt.tv_sec * 1000 + mt.tv_nsec / 1000000;
    return b > m ? (b - m) : 0;
}

static bool is_loopback_diag_dst(int fam, const uint32_t dst[4])
{
    if (fam == AF_INET) return (ntohl(dst[0]) >> 24) == 127 || dst[0] == 0;
    if (dst[0] == 0 && dst[1] == 0 && dst[2] == 0 && ntohl(dst[3]) <= 1) return true;
    if (dst[0] == 0 && dst[1] == 0 && dst[2] == htonl(0xffff) && (ntohl(dst[3]) >> 24) == 127) return true;
    return false;
}

/* Destroys stale established outbound TCP sockets of MV_XRAY_UID via SOCK_DESTROY after deep Doze sleep
 * so persistent XHTTP/H2/gRPC/Mux streams reconnect immediately on the first packet instead of hanging.
 * Returns >= 0 (number destroyed, or 0 if none existed), or -1 if SOCK_DESTROY is unsupported. */
static int destroy_stale_xray_sockets(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 1 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    enum { MAX_KILL = 128 };
    struct { uint8_t fam; struct inet_diag_sockid id; } targets[MAX_KILL];
    int nt = 0;
    unsigned seq = 1;

    for (int f = 0; f < 2; f++) {
        uint8_t fam = f ? AF_INET6 : AF_INET;
        struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } req;
        memset(&req, 0, sizeof req);
        req.h.nlmsg_len = NLMSG_LENGTH(sizeof req.r);
        req.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.h.nlmsg_seq = seq++;
        req.r.sdiag_family = fam;
        req.r.sdiag_protocol = IPPROTO_TCP;
        /* TCP_ESTABLISHED (1), TCP_SYN_SENT (2), TCP_CLOSE_WAIT (8) */
        req.r.idiag_states = (1u << 1) | (1u << 2) | (1u << 8);
        struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
        if (sendto(fd, &req, req.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) < 0) continue;

        char buf[8192] __attribute__((aligned(4)));
        bool done = false;
        while (!done) {
            ssize_t r = recv(fd, buf, sizeof buf, 0);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (r == 0) break;
            int left = (int)r;
            for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)left); h = NLMSG_NEXT(h, left)) {
                if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { done = true; break; }
                if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg))) continue;
                struct inet_diag_msg *dm = NLMSG_DATA(h);
                if (dm->idiag_uid != MV_XRAY_UID) continue;
                if (is_loopback_diag_dst(fam, dm->id.idiag_dst)) continue;
                if (nt < MAX_KILL) {
                    targets[nt].fam = fam;
                    targets[nt].id = dm->id;
                    nt++;
                }
            }
        }
    }

    int destroyed = 0, unsupported = 0;
    for (int i = 0; i < nt; i++) {
        struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } del;
        memset(&del, 0, sizeof del);
        del.h.nlmsg_len = NLMSG_LENGTH(sizeof del.r);
        del.h.nlmsg_type = SOCK_DESTROY;
        del.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
        del.h.nlmsg_seq = seq++;
        del.r.sdiag_family = targets[i].fam;
        del.r.sdiag_protocol = IPPROTO_TCP;
        del.r.idiag_states = 0xffffffffu;
        del.r.id = targets[i].id;
        struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
        if (sendto(fd, &del, del.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) < 0) { unsupported = 1; break; }
        char ack[256] __attribute__((aligned(4)));
        ssize_t r = recv(fd, ack, sizeof ack, 0);
        if (r >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            struct nlmsghdr *h = (struct nlmsghdr *)ack;
            if (h->nlmsg_type == NLMSG_ERROR) {
                int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
                if (e == 0 || e == -ENOENT) destroyed++;
                else if (e == -EOPNOTSUPP || e == -EINVAL || e == -EPERM) { unsupported = 1; break; }
            }
        }
    }
    close(fd);
    return (nt > 0 && destroyed == 0 && unsupported) ? -1 : destroyed;
}

static void check_suspend_wake(int64_t *last_gap_ms)
{
    int64_t cur = suspend_gap_ms();
    if (*last_gap_ms > 0 && cur > *last_gap_ms && (cur - *last_gap_ms) >= 45000) {
        int64_t slept_s = (cur - *last_gap_ms) / 1000;
        *last_gap_ms = cur;
        sysdns_invalidate_cache();
        if (proc_running("xray")) {
            int k = destroy_stale_xray_sockets();
            if (k >= 0) {
                if (k > 0) log_msg("doze wake (%llds suspend): reset %d stale outbound TCP sockets", (long long)slept_s, k);
            } else {
                log_msg("doze wake (%llds suspend): SOCK_DESTROY unavailable, reloading xray", (long long)slept_s);
                control_submit("reload");
            }
        }
        return;
    }
    if (cur > 0) *last_gap_ms = cur;
}

/* Drains the socket; returns a bitmask of what changed: 1 = route/rule, 2 = link/address. */
static int drain(int fd)
{
    char buf[8192] __attribute__((aligned(4))); int what = 0;
    ssize_t r;
    for (;;) {
        r = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                memset(g_ra_tbl, 0, sizeof g_ra_tbl);
                what |= 3;   /* netlink socket queue overflowed: force full route + address resync */
            }
            break;
        }
        if (r == 0) break;
        int left = (int)r;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
            switch (h->nlmsg_type) {
            case RTM_NEWROUTE: case RTM_DELROUTE: case RTM_NEWRULE: case RTM_DELRULE: what |= 1; break;
            case RTM_NEWLINK: case RTM_DELLINK: what |= 2; break;
            case RTM_NEWADDR: case RTM_DELADDR:
                if (ra_addr_changed(h)) what |= 2;
                break;
            default: what |= 1; break;
            }
        }
    }
    return what;
}

/* Engines that follow addresses / hotspot interfaces (tproxy.c, tether.c) are driven from this one netlink
 * thread instead of each keeping its own socket and 10 s poll timer. Called WITHOUT g_lock. */
static void net_hooks(void)
{
    tproxy_net_event();
    tether_net_event();
}

static void monitor_main(int stop_fd)
{
    int nl = nl_monitor_open();
    g_last_act_init = false;
    g_last_act_if[0] = 0;
    g_last_act_v4[0] = 0;
    memset(g_ra_tbl, 0, sizeof g_ra_tbl);
    int64_t last_suspend_gap = suspend_gap_ms();
    char cur_act[64] = "", cur_up[64] = "";
    if (nl < 0) { log_msg("interface monitor: netlink open failed (%s)", strerror(-nl)); return; }

    real_iface_refresh();
    pthread_mutex_lock(&g_lock);
    remove_legacy_uid_rules();
    apply_backup_rule();
    if (get_active_interface(cur_act, sizeof cur_act) < 0) cur_act[0] = 0;
    if (rule_target(cur_up, sizeof cur_up) < 0) cur_up[0] = 0;
    if (is_auto_mode() && cur_up[0]) snprintf(cur_act, sizeof cur_act, "%s", cur_up);
    if (cur_act[0] || cur_up[0]) {
        log_msg("initial active interface: %s, upstream: %s", cur_act[0] ? cur_act : "none", cur_up[0] ? cur_up : "none");
        if (apply_uid_rule(cur_up) != 0) cur_up[0] = 0;
        ula_apply(cur_act);
    } else {
        log_msg("no active interface at startup");
        apply_uid_rule("");                           /* unreachable until a network shows up */
    }
    pthread_mutex_unlock(&g_lock);

    unsigned idle_ticks = 0;
    unsigned idle_streak = 0;
    for (;;) {
        struct pollfd p[2] = { { nl, POLLIN, 0 }, { stop_fd, POLLIN, 0 } };
        /* adaptive idle timeout: 2s after event/retry, then 10s x2, then 60s when stable */
        int timeout_ms = (!cur_act[0] || g_retry_fast || idle_streak == 0) ? 2000 : (idle_streak <= 2 ? 10000 : 60000);
        int pr = poll(p, 2, timeout_ms);
        if (pr < 0 && errno != EINTR) break;
        if (p[1].revents) break;
        check_suspend_wake(&last_suspend_gap);
        if (pr == 0) {
            idle_streak++;
            real_iface_poll(false);
            pthread_mutex_lock(&g_lock);
            on_event(cur_act, cur_up, sizeof cur_act);
            pthread_mutex_unlock(&g_lock);
            if (++idle_ticks % 6 == 0 || timeout_ms >= 60000) net_hooks();     /* safety net for missed netlink msg */
            continue;
        }
        if (!(p[0].revents & POLLIN)) continue;
        int what = drain(nl);
        if (what == 0) continue;                     /* pure IPv6 RA lifetime refresh: stay asleep */
        idle_streak = 0;
        /* Debounce: a handover emits dozens of messages; act once it goes quiet. */
        for (int absorbed = 0; absorbed < 200; absorbed++) {
            struct pollfd q[2] = { { nl, POLLIN, 0 }, { stop_fd, POLLIN, 0 } };
            int r = poll(q, 2, 1000);
            if (r <= 0 || q[1].revents) break;
            what |= drain(nl);
        }
        if (worker_wait(stop_fd, 0)) break;
        /* GetRealInterface (app_process, ~1 s) only when routing changed: IPv6 RAs refresh addresses every
         * couple of minutes on cellular and must not spawn it each time. */
        if (what & 1) real_iface_poll(true);
        pthread_mutex_lock(&g_lock);
        on_event(cur_act, cur_up, sizeof cur_act);
        pthread_mutex_unlock(&g_lock);
        net_hooks();
    }
    close(nl);
    log_msg("interface monitor exiting");
}

void iface_monitor_start(void)
{
    worker_stop(&g_mon);
    if (worker_start(&g_mon, "monitor_net_interfaces", monitor_main) == 0)
        log_msg("interface monitor running");
}
/* Engines that depend on the shared netlink thread make sure it runs (it may have been stopped by hand). */
void iface_monitor_ensure(void)
{
    if (!g_mon.started) iface_monitor_start();
}
void iface_monitor_stop(void) { worker_stop(&g_mon); log_msg("interface monitor stopped"); }
