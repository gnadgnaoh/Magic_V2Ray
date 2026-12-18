/* IPv6 ULA decoy (service.sh "IPv6 ULA decoy"): gives the physical interface a
 * private IPv6 address + default route so apps believe IPv6 works. */
#include "service.h"
#include "netlink.h"
#include "privdrop.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <errno.h>
#include <stdarg.h>
#include <unistd.h>

/* ula_apply runs on every network event: log a state only when it changes. */
static char g_note[160];
static void ula_note(const char *fmt, ...)
{
    char b[160]; va_list ap;
    va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    if (strcmp(b, g_note)) { snprintf(g_note, sizeof g_note, "%s", b); log_msg("%s", b); }
}

static int ula_suffix(char *out, size_t cap)
{
    char b[64];
    if (u_read(ULA_SUFFIX_FILE, b, sizeof b) > 0) { u_trim(b); if (b[0]) { snprintf(out, cap, "%s", b); return 0; } }
    uint8_t r[4];
    if (getrandom(r, sizeof r, 0) != (ssize_t)sizeof r) return -1;
    unsigned hi = (r[0] << 8) | r[1], lo = (r[2] << 8) | r[3];
    if (hi == 0) hi = 1;       /* a zero first group would be compressed away by the kernel's text form */
    snprintf(out, cap, "%x:%x", hi, lo);
    u_write(ULA_SUFFIX_FILE, out);
    return 0;
}

static void addr_del_both(const struct in6_addr *a, const char *dev)
{
    nl_addr_del(AF_INET6, dev, a, 64);
    nl_addr_del(AF_INET6, dev, a, 128);
}

/* Dedicated low-priority table (107) and uid-excluding rule (pref 31990) for the decoy IPv6 default route,
 * so MV_XRAY_UID (Xray's `direct` outbound) never sees the fake default route or wastes Happy Eyeballs
 * attempts dialing global IPv6 on IPv4-only networks. Falls back to the interface's own table on ancient
 * (< 4.10) kernels lacking FRA_UID_RANGE. */
#define ULA_DEC_TABLE 107
#define ULA_DEC_PREF  31990

static void ula_dec_rules(bool on)
{
    nl_rule del = NL_RULE(AF_INET6);
    del.pref = ULA_DEC_PREF;
    nl_rule_del_all(&del);
    if (!on) return;
    const struct { uint32_t lo, hi; } ranges[2] = {
        { 0, MV_XRAY_UID - 1 },
        { MV_XRAY_UID + 1u, 2147483647u },
    };
    for (int i = 0; i < 2; i++) {
        nl_rule r = NL_RULE(AF_INET6);
        r.pref = ULA_DEC_PREF;
        r.table = ULA_DEC_TABLE;
        r.has_uid = true;
        r.uid_lo = ranges[i].lo;
        r.uid_hi = ranges[i].hi;
        int rc = nl_rule_add(&r);
        if (rc < 0 && rc != -EEXIST) {
            nl_rule_del_all(&del);
            return;
        }
    }
}

/* True when `iface` already has a real non-decoy 2000::/3 Global Unicast IPv6 address AND a native default route. */
static bool iface_has_native_global_v6(const char *iface)
{
    int tbl = table_for_iface(iface);
    if (tbl <= 0 || !nl_table_has_default(AF_INET6, (uint32_t)tbl)) return false;
    char list[1024] = "";
    if (nl_addr_list_v6(iface, list, sizeof list) <= 0) return false;
    char *save = NULL;
    for (char *tok = strtok_r(list, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, tok, &a6) != 1) continue;
        const uint8_t *b = a6.s6_addr;
        /* 2000::/3 excluding 2001:db8::/32 (RFC 3849 doc / our decoy ULA_PREFIX) */
        if ((b[0] & 0xe0) == 0x20 && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8))
            return true;
    }
    return false;
}

/* Removes the decoy route from the private decoy table and any legacy interface table. */
static void route_remove(void)
{
    ula_dec_rules(false);
    nl_route_flush_table(AF_INET6, ULA_DEC_TABLE);
    char tbl[16], ifn[64];
    if (u_read(ULA_TABLE_FILE, tbl, sizeof tbl) > 0 && u_read(ULA_IFACE_FILE, ifn, sizeof ifn) > 0) {
        u_trim(ifn);
        int t = atoi(tbl);
        if (ifn[0] && t > 0 && t != ULA_DEC_TABLE)
            nl_route_del_default(AF_INET6, (uint32_t)t, ifn, ULA_ROUTE_METRIC);
    }
    unlink(ULA_TABLE_FILE);
}

/* Installs the decoy default route in isolated table 107 (excluding MV_XRAY_UID), falling back to the
 * interface's own table only if FRA_UID_RANGE is unavailable on the running kernel. */
static void route_apply(const char *iface, const struct in6_addr *a, bool fresh)
{
    if (fresh) nl_route_flush_table(AF_INET6, ULA_DEC_TABLE);
    ula_dec_rules(true);
    if (nl_uid_rule_exists(AF_INET6, ULA_DEC_PREF, 0, ULA_DEC_TABLE) ||
        nl_rule_exists(AF_INET6, ULA_DEC_PREF, false, 0, ULA_DEC_TABLE)) {
        int rc = nl_route_add_default(AF_INET6, ULA_DEC_TABLE, iface, a, ULA_ROUTE_METRIC);
        if (rc == 0 || rc == -EEXIST) {
            u_writef(ULA_TABLE_FILE, "%d\n", ULA_DEC_TABLE);
            return;
        }
    }
    ula_dec_rules(false);
    int tbl = table_for_iface(iface);
    if (tbl < 0) { log_msg("ULA: no routing table for %s", iface); return; }
    if (fresh) nl_route_del_default(AF_INET6, (uint32_t)tbl, iface, ULA_ROUTE_METRIC);
    int rc = nl_route_add_default(AF_INET6, (uint32_t)tbl, iface, a, ULA_ROUTE_METRIC);
    if (rc < 0 && rc != -EEXIST) { log_msg("ULA: route add failed on %s (table %d): %s", iface, tbl, strerror(-rc)); return; }
    u_writef(ULA_TABLE_FILE, "%d\n", tbl);
}

void ula_apply(const char *iface)
{
    char suffix[40], text[128], flag[16], old[64];
    struct in6_addr addr;
    if (!iface || !*iface || !strcmp(iface, TUN_NAME)) return;
    if (!u_exists(ULA_FLAG)) { LOGD("ULA: skipped, decoy not enabled (no %s)", ULA_FLAG); return; }
    if (ula_suffix(suffix, sizeof suffix) < 0) { log_msg("ULA: could not generate address"); return; }
    snprintf(text, sizeof text, "%s%s", ULA_PREFIX, suffix);
    if (inet_pton(AF_INET6, text, &addr) != 1) { log_msg("ULA: bad address %s", text); return; }

    int len = 128;           /* flag content = prefix length; anything odd -> /128 */
    if (u_read(ULA_FLAG, flag, sizeof flag) > 0 && atoi(flag) == 64) len = 64;

    if (u_read(ULA_IFACE_FILE, old, sizeof old) > 0) u_trim(old); else old[0] = 0;
    if (old[0] && strcmp(old, iface)) { route_remove(); addr_del_both(&addr, old); log_msg("ULA: removed %s from %s", text, old); }

    /* When native Global Unicast IPv6 is already live on `iface` (and hotspot /64 advertising is not needed),
     * withdraw any decoy so native IPv6 source selection and routing run undisturbed. */
    if (len == 128 && iface_has_native_global_v6(iface)) {
        route_remove();
        if (nl_addr_has(AF_INET6, iface, &addr, 128) || nl_addr_has(AF_INET6, iface, &addr, 64)) {
            addr_del_both(&addr, iface);
            unlink(ULA_IFACE_FILE);
        }
        ula_note("ULA: native global IPv6 active on %s, decoy skipped", iface);
        return;
    }

    if (nl_addr_has(AF_INET6, iface, &addr, len)) {
        u_write(ULA_IFACE_FILE, iface);
        // ula_note("ULA: %s/%d already on %s", text, len, iface);
        route_apply(iface, &addr, false);
        return;
    }
    /* Address can't be re-added with a different prefix length: drop both first. */
    addr_del_both(&addr, iface);
    if (nl_addr_add(AF_INET6, iface, &addr, len, NL_ADDR_NODAD | NL_ADDR_NOPREFIXROUTE, true) == 0 ||
        nl_addr_add(AF_INET6, iface, &addr, len, 0, true) == 0) {
        if (len == 64) {     /* on-link /64 on the upstream would misroute hotspot replies */
            struct in6_addr pfx; inet_pton(AF_INET6, ULA_PREFIX, &pfx);
            nl_route_del_dev(AF_INET6, &pfx, 64, iface);
        }
        u_write(ULA_IFACE_FILE, iface);
        log_msg("ULA: added %s/%d to %s (%s)", text, len, iface,
                nl_addr_has(AF_INET6, iface, &addr, len) ? "visible in kernel" : "NOT visible right after add");
        route_apply(iface, &addr, true);
        return;
    }
    log_msg("ULA: failed to add %s/%d to %s", text, len, iface);
}

void ula_remove(void)
{
    char old[64], suffix[40], text[128]; struct in6_addr a;
    route_remove();
    if (u_read(ULA_IFACE_FILE, old, sizeof old) > 0) {
        u_trim(old);
        if (old[0]) {
            if (u_read(ULA_SUFFIX_FILE, suffix, sizeof suffix) > 0) {
                u_trim(suffix);
                snprintf(text, sizeof text, "%s%s", ULA_PREFIX, suffix);
                if (suffix[0] && inet_pton(AF_INET6, text, &a) == 1) addr_del_both(&a, old);
            }
            log_msg("ULA: removed from %s", old);
        }
    }
    unlink(ULA_FLAG); unlink(ULA_IFACE_FILE);
}
