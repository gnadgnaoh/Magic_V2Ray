/* Root engine "tproxy": kernel Netfilter xt_TPROXY + policy routing to loopback.
 *
 * Written natively on Magic V2Ray's atomic xtables + rtnetlink stack for universal
 * compatibility across Android 8..17+ kernels (3.10/3.18/4.x/5.x/6.x), SoCs and ROMs:
 *
 *   - No TUN device (xraytun0), no CONNMARK (immune to OEM/SLA connmark writers),
 *     no xt_addrtype (often disabled on Qualcomm kernels), and no ip6tables nat
 *     or DNS DNAT (avoids conntrack vs FakeUDP source-binding collisions).
 *   - Local traffic is filtered in mangle/OUTPUT (XRAY_TP_OUT): Xray's own uid+gid,
 *     Exclude Apps (XRAY_EXCLUDE_APP), bypass interfaces, networkMode, radio (1001),
 *     464xlat clatd (1029), IPSec/VoWiFi (:500/:4500) and the device's own interface
 *     addresses (XRAY_TP_LOCAL) return unmarked. Non-local DNS (:53) is marked ahead
 *     of private LAN CIDRs so router/CGNAT resolvers (192.168.x.1, 10.x, 100.64.x)
 *     reach Xray's dns-out with their original destination preserved.
 *   - Marked packets hit `ip rule pref 990 fwmark PROXY_MARK/PROXY_MARK lookup 100`
 *     (`local default dev lo`) and enter mangle/PREROUTING (XRAY_TP_PRE) on `lo`,
 *     where a 3-rule O(1) fast path hands them to Xray's IP_TRANSPARENT listener.
 *   - WAN ingress packets on wlan0 / rmnet / ccmni fail `-i lo` and active hotspot
 *     interface checks in a handful of instructions: Strict RPF, incoming LAN tools
 *     and carrier IMS/VoLTE traffic are never touched.
 *   - Hotspot clients (when allowTether is on) are intercepted only on detected AP /
 *     USB / BT-PAN interfaces, with a dedicated connected-subnet reply table (106 at
 *     pref 995, ahead of Xray's pinned-upstream uid rule at pref 1000) so FakeUDP and
 *     transparent TCP replies always return to tethered clients.
 *   - A netlink address/link monitor keeps XRAY_TP_LOCAL, hotspot hooks and reply
 *     routes synchronised on network handovers and hotspot toggles. */
#include "service.h"
#include "ipt.h"
#include "netlink.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define SPEC IPT_SPEC
#define NOP(x) ((void)(x))

#define TP_OUT_CHAIN    "XRAY_TP_OUT"
#define TP_CLS_CHAIN    "XRAY_TP_CLS"   /* classifier: only NEW flows walk it when connmark is available */
#define TP_PRE_CHAIN    "XRAY_TP_PRE"
#define TP_DIVERT_CHAIN "XRAY_TP_DIVERT"
#define TP_HS_CHAIN     "XRAY_TP_HS"
#define TP_LOCAL_CHAIN  "XRAY_TP_LOCAL"
#define TP_NET_CHAIN    "XRAY_TP_NET"
#define TP_IN_CHAIN     "XRAY_TP_IN"
#define TP_V6BLK_CHAIN  "XRAY_TP_V6BLK"
#define TP_FWD_CHAIN    "XRAY_TP_FWD"
#define TP_MSS_CHAIN    "XRAY_TP_MSS"
#define MV_TCPMSS_PMTU  0xffffu

#define TP_TABLE        100
#define TP_PREF         990
#define TP_REPLY_TABLE  106
#define TP_REPLY_PREF   995
#define ANDROID_TBL_BASE 1000
/* Bit 29 (adjacent to PROXY_MARK bit 30): stored ONLY in ctmark to cache bypassed flows in O(1). */
#define TP_BYPASS_MARK  0x20000000u

#define MAX_LOCAL_IPS   64
#define MAX_HS_IFS      16
#define MAX_HS_ROUTES   64

#define AID_RADIO_UID   1001u
#define AID_CLAT_UID    1029u
#define AID_TETHER_DNS  1052u

typedef struct {
    int fam;
    uint8_t net[16];
    int plen;
    char dev[IF_NAMESIZE];
} hs_rt_t;

typedef struct {
    char v4[MAX_LOCAL_IPS][INET_ADDRSTRLEN];
    int n4;
    char v6[MAX_LOCAL_IPS][INET6_ADDRSTRLEN];
    int n6;
    char hs[MAX_HS_IFS][IF_NAMESIZE];
    int nhs;
    hs_rt_t rt[MAX_HS_ROUTES];
    int nrt;
} tp_dyn_t;

/* Lock order: g_lock (caller) -> g_tp_mu -> ipt.c glock. tproxy_net_event() runs on the iface.c netlink thread
 * WITHOUT g_lock, so it can never deadlock with stop_xray()/clear_routing_rules(). */
static pthread_mutex_t g_tp_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_tp_active;
static bool g_tp_have6;
static bool g_tp_ipv6;
static bool g_tp_tether;
static bool g_tp_root_direct;
static int  g_tp_port;
static int  g_tp_web_port;
static bool g_tp_cm4, g_tp_cm6;   /* CONNMARK target + connmark match usable (per family) */
static bool g_tp_sock4, g_tp_sock_tr4, g_tp_sock6;   /* xt_socket match (DIVERT fast path) */
static char g_tp_bypass[8][IF_NAMESIZE];
static int  g_tp_nbypass;
static tp_dyn_t g_dyn;

/* ===================================================== config detection === */

static const char *skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *skip_str(const char *p, const char *end)
{
    /* p points past the opening '"' */
    while (p < end) {
        if (*p == '\\') { p += (p + 1 < end) ? 2 : 1; continue; }
        if (*p == '"') return p + 1;
        p++;
    }
    return end;
}

/* Matches `"key" : "val"` inside [s, end), ignoring string literals that only
 * mention the text inside remarks or paths. */
static bool obj_has_kv_str(const char *s, const char *end, const char *key, const char *val)
{
    size_t kl = strlen(key), vl = strlen(val);
    const char *p = s;
    while (p < end) {
        if (*p != '"') { p++; continue; }
        const char *ks = p + 1, *ke = skip_str(ks, end);
        if (ke > end) break;
        size_t len = (size_t)(ke - 1 - ks);
        p = skip_ws(ke, end);
        if (len == kl && !memcmp(ks, key, kl) && p < end && *p == ':') {
            p = skip_ws(p + 1, end);
            if (p < end && *p == '"') {
                const char *vs = p + 1, *ve = skip_str(vs, end);
                if ((size_t)(ve - 1 - vs) == vl && !memcmp(vs, val, vl)) return true;
                p = ve;
                continue;
            }
        }
    }
    return false;
}

/* Extracts top-level (depth == 1) `"port": <1..65535>` from one inbound `{...}` object. */
static int obj_top_port(const char *s, const char *end)
{
    int depth = 0;
    const char *p = s;
    while (p < end) {
        char c = *p;
        if (c == '"') {
            const char *ks = p + 1, *ke = skip_str(ks, end);
            if (depth == 1 && (size_t)(ke - 1 - ks) == 4 && !memcmp(ks, "port", 4)) {
                const char *q = skip_ws(ke, end);
                if (q < end && *q == ':') {
                    q = skip_ws(q + 1, end);
                    if (q < end && *q == '"') q++;
                    if (q < end && *q >= '1' && *q <= '9') {
                        long v = strtol(q, NULL, 10);
                        if (v >= 1 && v <= 65535) return (int)v;
                    }
                }
            }
            p = ke;
            continue;
        }
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
        p++;
    }
    return 0;
}

/* Finds the inbound object that asks for TPROXY (`"tproxy": "tproxy"` in its sockopt) in a config text.
 * [*os, *oe) is the object's span; *port its top-level port (TPROXY_PORT when absent). */
static bool tp_find_inbound(const char *buf, size_t n, size_t *os_out, size_t *oe_out, int *port_out)
{
    const char *end = buf + n, *p = buf;
    while (p < end) {
        if (*p != '"') { p++; continue; }
        const char *ks = p + 1, *ke = skip_str(ks, end);
        p = skip_ws(ke, end);
        if (!((size_t)(ke - 1 - ks) == 8 && !memcmp(ks, "inbounds", 8) && p < end && *p == ':')) continue;
        p = skip_ws(p + 1, end);
        if (p >= end || *p != '[') continue;
        p++;
        int arr_depth = 1;
        while (p < end && arr_depth > 0) {
            if (*p == '"') { p = skip_str(p + 1, end); continue; }
            if (*p == '[') { arr_depth++; p++; continue; }
            if (*p == ']') { arr_depth--; p++; continue; }
            if (*p == '{' && arr_depth == 1) {
                const char *os = p++;
                int od = 1;
                while (p < end && od > 0) {
                    if (*p == '"') { p = skip_str(p + 1, end); continue; }
                    if (*p == '{') od++;
                    else if (*p == '}') od--;
                    p++;
                }
                if (obj_has_kv_str(os, p, "tproxy", "tproxy")) {
                    int op = obj_top_port(os, p);
                    if (os_out) *os_out = (size_t)(os - buf);
                    if (oe_out) *oe_out = (size_t)(p - buf);
                    if (port_out) *port_out = op > 0 ? op : TPROXY_PORT;
                    return true;
                }
                continue;
            }
            p++;
        }
    }
    return false;
}

static char *read_config(const char *path, int *len)
{
    size_t cap = 4 << 20;
    char *buf = malloc(cap);
    if (!buf) return NULL;
    int n = u_read(path, buf, cap - 1);
    if (n <= 0) { free(buf); return NULL; }
    buf[n] = 0;
    *len = n;
    return buf;
}

typedef struct { dev_t dev; ino_t ino; off_t size; long ms, mns; } file_id;
static bool file_id_get(const char *path, file_id *id)
{
    struct stat st;
    if (stat(path, &st) != 0) return false;
    id->dev = st.st_dev; id->ino = st.st_ino; id->size = st.st_size;
    id->ms = (long)st.st_mtim.tv_sec; id->mns = (long)st.st_mtim.tv_nsec;
    return true;
}
static bool file_id_eq(const file_id *a, const file_id *b)
{
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->ms == b->ms && a->mns == b->mns;
}

/* Start / reload ask 2-3 times in a row: answer from the last parse while the file is unchanged. */
static bool tp_cfg_cached(const char *path, int *port_out)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static struct { char path[300]; file_id id; bool valid, found; int port; } c;
    file_id id;
    bool have = file_id_get(path, &id);
    pthread_mutex_lock(&mu);
    if (have && c.valid && !strcmp(c.path, path) && file_id_eq(&c.id, &id)) {
        bool f = c.found; int pt = c.port;
        pthread_mutex_unlock(&mu);
        if (f && port_out) *port_out = pt;
        return f;
    }
    pthread_mutex_unlock(&mu);
    int len = 0, port = TPROXY_PORT;
    char *buf = read_config(path, &len);
    bool found = buf && tp_find_inbound(buf, (size_t)len, NULL, NULL, &port);
    free(buf);
    if (have) {
        pthread_mutex_lock(&mu);
        snprintf(c.path, sizeof c.path, "%s", path);
        c.id = id; c.found = found; c.port = port; c.valid = true;
        pthread_mutex_unlock(&mu);
    }
    if (found && port_out) *port_out = port;
    return found;
}

/* ============================================ TPROXY -> TUN fallback === */
/* When this kernel cannot run TPROXY (no xt_TPROXY, rules rejected) or the post-start self-test sees no TCP
 * connection reach Xray, the engine is switched to TUN for the rest of this service run: the active config is
 * copied with its TPROXY inbound replaced by a TUN inbound (same tag, same sniffing), and every reader of the
 * config path (spawn_xray, the engine detectors) is given that copy. A config without TPROXY (user picked
 * another engine) is used as-is again. Cleared when the service restarts (reboot). */
#define TP_FALLBACK_CONFIG RUN_DIR "/config.tunfallback.json"
static pthread_mutex_t g_fb_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_fb_on;
static file_id g_fb_src;
static char g_fb_src_path[300];

void tproxy_mark_broken(const char *why)
{
    pthread_mutex_lock(&g_fb_mu);
    if (!g_fb_on) log_msg("tproxy: %s -> switching this device to the TUN engine until the service restarts", why);
    g_fb_on = true;
    g_fb_src_path[0] = 0;              /* force a rebuild of the copy */
    pthread_mutex_unlock(&g_fb_mu);
}

bool tproxy_fallback_active(void)
{
    pthread_mutex_lock(&g_fb_mu);
    bool on = g_fb_on;
    pthread_mutex_unlock(&g_fb_mu);
    return on;
}

/* `"sniffing": {...}` of the inbound object [os, oe), copied verbatim; NULL when absent. */
static char *dup_sniffing(const char *os, const char *oe)
{
    int depth = 0;
    for (const char *p = os; p < oe; ) {
        if (*p == '"') {
            const char *ks = p + 1, *ke = skip_str(ks, oe);
            if (depth == 1 && (size_t)(ke - 1 - ks) == 8 && !memcmp(ks, "sniffing", 8)) {
                const char *q = skip_ws(ke, oe);
                if (q < oe && *q == ':') {
                    q = skip_ws(q + 1, oe);
                    if (q < oe && *q == '{') {
                        const char *s = q; int d = 0;
                        while (q < oe) {
                            if (*q == '"') { q = skip_str(q + 1, oe); continue; }
                            if (*q == '{') d++;
                            else if (*q == '}' && --d == 0) { q++; break; }
                            q++;
                        }
                        return strndup(s, (size_t)(q - s));
                    }
                }
            }
            p = ke;
            continue;
        }
        if (*p == '{' || *p == '[') depth++;
        else if (*p == '}' || *p == ']') depth--;
        p++;
    }
    return NULL;
}

static bool write_tun_fallback(const char *src)
{
    int len = 0;
    char *buf = read_config(src, &len);
    if (!buf) return false;
    size_t os = 0, oe = 0;
    bool ok = false;
    if (tp_find_inbound(buf, (size_t)len, &os, &oe, NULL)) {
        char mv[16] = ""; int mtu = 1350;
        if (settings_query("mtu", mv, sizeof mv) && mv[0]) mtu = atoi(mv);
        if (mtu < 1280 || mtu > 9000) mtu = 1350;
        char *sniff = dup_sniffing(buf + os, buf + oe);
        char tmp[320];
        snprintf(tmp, sizeof tmp, "%s.new", TP_FALLBACK_CONFIG);
        FILE *f = fopen(tmp, "we");
        if (f) {
            fchmod(fileno(f), 0600);
            fwrite(buf, 1, os, f);
            fprintf(f, "{\"tag\": \"tun-in\", \"protocol\": \"tun\", \"settings\": {\"name\": \"%s\", \"mtu\": %d}%s%s}",
                    TUN_NAME, mtu, sniff ? ", \"sniffing\": " : "", sniff ? sniff : "");
            fwrite(buf + oe, 1, (size_t)len - oe, f);
            ok = fclose(f) == 0 && rename(tmp, TP_FALLBACK_CONFIG) == 0;
            if (!ok) unlink(tmp);
        }
        free(sniff);
    }
    free(buf);
    return ok;
}

/* The config every engine reader must use: the user's / session's config, or its TUN copy (see above). */
const char *mv_config_path(char *buf, size_t cap)
{
    char src[300];
    u_ov_path(src, sizeof src, CONFIG_NAME, DATADIR "/" CONFIG_NAME);
    snprintf(buf, cap, "%s", src);
    pthread_mutex_lock(&g_fb_mu);
    bool on = g_fb_on;
    pthread_mutex_unlock(&g_fb_mu);
    if (!on || !tp_cfg_cached(src, NULL)) return buf;
    file_id id;
    if (!file_id_get(src, &id)) return buf;
    pthread_mutex_lock(&g_fb_mu);
    bool fresh = !strcmp(g_fb_src_path, src) && file_id_eq(&g_fb_src, &id) && u_exists(TP_FALLBACK_CONFIG);
    if (!fresh) {
        u_mkdir_p(RUN_DIR, 0700);
        if (write_tun_fallback(src)) {
            snprintf(g_fb_src_path, sizeof g_fb_src_path, "%s", src);
            g_fb_src = id;
            fresh = true;
            log_msg("tproxy: TUN fallback config written (%s)", TP_FALLBACK_CONFIG);
        } else log_msg("tproxy: cannot write the TUN fallback config, keeping TPROXY");
    }
    pthread_mutex_unlock(&g_fb_mu);
    if (fresh) snprintf(buf, cap, "%s", TP_FALLBACK_CONFIG);
    return buf;
}

bool tproxy_config_port(int *port_out)
{
    char path[300];
    mv_config_path(path, sizeof path);
    return tp_cfg_cached(path, port_out);
}
/* ============================================= local IPs & hotspot scan === */

static bool sel_match(const char *sel, const char *name)
{
    size_t n = strlen(sel);
    if (n && sel[n - 1] == '+') return !strncmp(sel, name, n - 1);
    return !strcmp(sel, name);
}

static bool is_bypass_iface(const char *name)
{
    for (int i = 0; i < g_tp_nbypass; i++)
        if (sel_match(g_tp_bypass[i], name)) return true;
    return false;
}

static bool is_tether_candidate(const char *name, const char *act_if)
{
    int n = 0;
    const char *const *sels = tether_selectors(&n);
    for (int i = 0; i < n; i++)
        if (sel_match(sels[i], name)) return true;
    /* Older Android devices run Wi-Fi AP on wlan0 itself while mobile data is the active upstream. */
    if (!strcmp(name, "wlan0") && act_if[0] && strcmp(act_if, "wlan0") != 0) return true;
    return false;
}

static bool iface_up(const char *name)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%.*s", (int)sizeof ifr.ifr_name - 1, name);
    bool up = ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP) != 0;
    close(s);
    return up;
}

static bool is_upstream_idx(const nl_deftbl *dt, unsigned idx)
{
    return nl_deftbl_has(dt, ANDROID_TBL_BASE + idx);
}

static void mask_prefix(int fam, const uint8_t *addr, int plen, uint8_t *out)
{
    int len = fam == AF_INET ? 4 : 16;
    memset(out, 0, 16);
    for (int i = 0; i < len; i++) {
        int bits = plen - i * 8;
        uint8_t m = bits >= 8 ? 0xff : bits <= 0 ? 0 : (uint8_t)(0xff << (8 - bits));
        out[i] = addr[i] & m;
    }
}

static int cmp_str_v4(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }
static int cmp_str_v6(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }
static int cmp_str_if(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

static void dump_family_addrs(int fd, int fam, unsigned seq, const char *act_if,
                              bool *hs_ok, bool *hs_checked, tp_dyn_t *d, const nl_deftbl *dt)
{
    struct { struct nlmsghdr n; struct ifaddrmsg a; } req;
    memset(&req, 0, sizeof req);
    req.n.nlmsg_len = NLMSG_LENGTH(sizeof req.a);
    req.n.nlmsg_type = RTM_GETADDR;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.n.nlmsg_seq = seq;
    req.a.ifa_family = (uint8_t)fam;
    struct sockaddr_nl dst = { .nl_family = AF_NETLINK };
    if (sendto(fd, &req, req.n.nlmsg_len, 0, (struct sockaddr *)&dst, sizeof dst) < 0) return;

    char *buf = malloc(32768);
    if (!buf) return;
    for (;;) {
        ssize_t r = recv(fd, buf, 32768, 0);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        size_t rem_sz = (size_t)r;
        (void)rem_sz;
        int left = (int)r;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { free(buf); return; }
            if (h->nlmsg_type != RTM_NEWADDR) continue;
            struct ifaddrmsg *ifa = NLMSG_DATA(h);
            if (ifa->ifa_family != fam) continue;
            char ifn[IF_NAMESIZE] = "";
            if (!if_indextoname(ifa->ifa_index, ifn)) continue;
            if (!strcmp(ifn, "lo") || !strcmp(ifn, TUN_NAME)) continue;

            struct rtattr *tb[IFA_MAX + 1];
            memset(tb, 0, sizeof tb);
            int alen = (int)IFA_PAYLOAD(h);
            for (struct rtattr *a = IFA_RTA(ifa); RTA_OK(a, alen); a = RTA_NEXT(a, alen))
                if (a->rta_type <= IFA_MAX) tb[a->rta_type] = a;

#ifndef IFA_F_OPTIMISTIC
#define IFA_F_OPTIMISTIC 0x04
#endif
#ifndef IFA_F_DADFAILED
#define IFA_F_DADFAILED  0x08
#endif

            uint32_t fl = tb[IFA_FLAGS] ? *(uint32_t *)RTA_DATA(tb[IFA_FLAGS]) : ifa->ifa_flags;
            /* Preserve RFC 4429 Optimistic DAD own-device IPv6 addresses, while always skipping DADFAILED or pure tentative. */
            if (fam == AF_INET6 && ((fl & IFA_F_DADFAILED) || ((fl & IFA_F_TENTATIVE) && !(fl & IFA_F_OPTIMISTIC)))) continue;

            struct rtattr *pa = tb[IFA_LOCAL] ? tb[IFA_LOCAL] : tb[IFA_ADDRESS];
            if (!pa) continue;
            const uint8_t *b = RTA_DATA(pa);
            char txt[INET6_ADDRSTRLEN] = "";

            if (fam == AF_INET) {
                if ((size_t)RTA_PAYLOAD(pa) < 4u) continue;
                if (b[0] == 0 || b[0] == 127 || (b[0] & 0xf0) >= 0xe0) continue;
                if (!inet_ntop(AF_INET, b, txt, sizeof txt)) continue;
                bool dup = false;
                for (int i = 0; i < d->n4; i++) if (!strcmp(d->v4[i], txt)) { dup = true; break; }
                if (!dup && d->n4 < MAX_LOCAL_IPS) snprintf(d->v4[d->n4++], INET_ADDRSTRLEN, "%s", txt);
            } else {
                if ((size_t)RTA_PAYLOAD(pa) < 16u) continue;
                bool zero = true;
                for (int i = 0; i < 16; i++) if (b[i]) { zero = false; break; }
                if (zero) continue;
                if (b[0] == 0xff) continue;                                /* multicast */
                if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) continue;       /* link-local: covered by fe80::/10 */
                bool v6_lo = true;
                for (int i = 0; i < 15; i++) if (b[i]) { v6_lo = false; break; }
                if (v6_lo && b[15] == 1) continue;                         /* ::1 */
                if (!inet_ntop(AF_INET6, b, txt, sizeof txt)) continue;
                bool dup = false;
                for (int i = 0; i < d->n6; i++) if (!strcmp(d->v6[i], txt)) { dup = true; break; }
                if (!dup && d->n6 < MAX_LOCAL_IPS) snprintf(d->v6[d->n6++], INET6_ADDRSTRLEN, "%s", txt);
            }

            /* Hotspot interface + connected reply subnet discovery */
            if (!g_tp_tether || ifa->ifa_index >= 1024u) continue;
            if (!hs_checked[ifa->ifa_index]) {
                hs_checked[ifa->ifa_index] = true;
                hs_ok[ifa->ifa_index] = (!act_if[0] || strcmp(ifn, act_if) != 0) &&
                                        !is_bypass_iface(ifn) &&
                                        is_tether_candidate(ifn, act_if) &&
                                        iface_up(ifn) &&
                                        !is_upstream_idx(dt, ifa->ifa_index);
            }
            if (!hs_ok[ifa->ifa_index]) continue;
            int plen = (int)ifa->ifa_prefixlen;
            if (fam == AF_INET && (plen <= 0 || plen > 30)) continue;
            if (fam == AF_INET6 && (plen <= 0 || plen > 120)) continue;

            bool have_if = false;
            for (int i = 0; i < d->nhs; i++) if (!strcmp(d->hs[i], ifn)) { have_if = true; break; }
            if (!have_if && d->nhs < MAX_HS_IFS) snprintf(d->hs[d->nhs++], IF_NAMESIZE, "%s", ifn);

            if (d->nrt < MAX_HS_ROUTES) {
                hs_rt_t rt;
                memset(&rt, 0, sizeof rt);
                rt.fam = fam;
                rt.plen = plen;
                mask_prefix(fam, b, plen, rt.net);
                snprintf(rt.dev, sizeof rt.dev, "%s", ifn);
                bool rdup = false;
                for (int i = 0; i < d->nrt; i++) if (!memcmp(&d->rt[i], &rt, sizeof rt)) { rdup = true; break; }
                if (!rdup) d->rt[d->nrt++] = rt;
            }
        }
    }
    free(buf);
}

static void collect_dyn(tp_dyn_t *d)
{
    memset(d, 0, sizeof *d);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return;
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
        char act_if[IF_NAMESIZE] = "";
        if (get_active_interface(act_if, sizeof act_if) < 0) act_if[0] = 0;
        bool *hs_ok = calloc(1024, sizeof *hs_ok);
        bool *hs_checked = calloc(1024, sizeof *hs_checked);
        if (hs_ok && hs_checked) {
            nl_deftbl dt;
            if (g_tp_tether) nl_deftbl_load(&dt); else memset(&dt, 0, sizeof dt);   /* one route dump per pass */
            dump_family_addrs(fd, AF_INET, 1, act_if, hs_ok, hs_checked, d, &dt);
            dump_family_addrs(fd, AF_INET6, 2, act_if, hs_ok, hs_checked, d, &dt);
        }
        free(hs_ok);
        free(hs_checked);
    }
    close(fd);
    if (d->n4 > 1) qsort(d->v4, (size_t)d->n4, sizeof d->v4[0], cmp_str_v4);
    if (d->n6 > 1) qsort(d->v6, (size_t)d->n6, sizeof d->v6[0], cmp_str_v6);
    if (d->nhs > 1) qsort(d->hs, (size_t)d->nhs, sizeof d->hs[0], cmp_str_if);
}

/* ================================================= policy routing rules === */

static void tp_mark_rule(int fam, bool on)
{
    nl_rule r = NL_RULE(fam);
    r.pref = TP_PREF;
    if (on) {
        r.table = TP_TABLE;
        r.has_mark = true;
        r.mark = PROXY_MARK;
        r.mask = PROXY_MARK;
        nl_rule d = NL_RULE(fam); d.pref = TP_PREF;
        nl_rule_del_all(&d);
        int rc = nl_rule_add(&r);
        if (rc < 0 && rc != -EEXIST) log_msg("tproxy: ip%s rule pref %d failed: %s", fam == AF_INET6 ? " -6" : "", TP_PREF, strerror(-rc));
    } else {
        nl_rule_del_all(&r);
    }
}

static void tp_reply_sync(const tp_dyn_t *d)
{
    nl_route_flush_table(AF_INET, TP_REPLY_TABLE);
    nl_route_flush_table(AF_INET6, TP_REPLY_TABLE);
    bool have4 = false, have6 = false;
    for (int i = 0; i < d->nrt; i++) {
        if (d->rt[i].fam == AF_INET6 && !g_tp_ipv6) continue;
        if (nl_route_add_net(d->rt[i].fam, TP_REPLY_TABLE, d->rt[i].dev, d->rt[i].net, d->rt[i].plen) == 0) {
            if (d->rt[i].fam == AF_INET) have4 = true;
            else have6 = true;
        }
    }
    for (int f = 0; f < 2; f++) {
        int fam = f ? AF_INET6 : AF_INET;
        bool want = f ? have6 : have4;
        nl_rule del = NL_RULE(fam); del.pref = TP_REPLY_PREF;
        nl_rule_del_all(&del);
        if (want) {
            nl_rule r = NL_RULE(fam);
            r.pref = TP_REPLY_PREF;
            r.table = TP_REPLY_TABLE;
            int rc = nl_rule_add(&r);
            if (rc < 0 && rc != -EEXIST) log_msg("tproxy: reply rule (v%d) failed: %s", f ? 6 : 4, strerror(-rc));
        }
    }
}

/* =================================================== firewall builders === */

static void loosen_rpf_for_tproxy(void)
{
    DIR *d = opendir("/proc/sys/net/ipv4/conf");
    u_write("/proc/sys/net/ipv4/conf/all/rp_filter", "2");
    u_write("/proc/sys/net/ipv4/conf/default/rp_filter", "2");
    u_write("/proc/sys/net/ipv4/conf/lo/rp_filter", "0");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' || !strcmp(e->d_name, "lo")) continue;
        char p[300];
        snprintf(p, sizeof p, "/proc/sys/net/ipv4/conf/%s/rp_filter", e->d_name);
        u_write(p, "2");
    }
    closedir(d);
}

static void ensure_clean_chain(ipt_tx *t, const char *chain)
{
    NOP(ipt_new_chain(t, chain));
    NOP(ipt_flush_chain(t, chain));
}

static void drop_hook_chain(ipt_tx *t, const char *hook, const char *chain)
{
    ipt_spec j = SPEC(.target = MVT_JUMP, .jump_chain = chain);
    while (ipt_delete(t, hook, &j) == 0) {}
    NOP(ipt_flush_chain(t, chain));
    NOP(ipt_delete_chain(t, chain));
}

static void fill_local_chain(ipt_tx *t, bool v6, const tp_dyn_t *d)
{
    ensure_clean_chain(t, TP_LOCAL_CHAIN);
    int n = v6 ? d->n6 : d->n4;
    for (int i = 0; i < n; i++) {
        char cidr[80];
        snprintf(cidr, sizeof cidr, "%s/%d", v6 ? d->v6[i] : d->v4[i], v6 ? 128 : 32);
        NOP(ipt_append(t, TP_LOCAL_CHAIN, &SPEC(.dst = cidr, .target = MVT_RETURN)));
    }
}

/* Rebuilds the dynamic head of XRAY_TP_OUT (WebUI sport bypass + soft-restart root direct window)
 * and XRAY_TP_PRE (WebUI dport bypass + lo fast-path + active hotspot jumps). */
static void fill_pre_chain(ipt_tx *t, bool v6, int port, int web_port, const tp_dyn_t *d)
{
    const char *on_ip = v6 ? "::1" : "127.0.0.1";
    ensure_clean_chain(t, TP_PRE_CHAIN);
    if (web_port > 0)
        NOP(ipt_append(t, TP_PRE_CHAIN, &SPEC(.proto = IPPROTO_TCP, .dport_lo = web_port, .target = MVT_RETURN)));

    /* Android sets net.ipv4.tcp_fwmark_accept=1: Xray's accepted sockets inherit the SYN's mark, PROXY_MARK
     * included, so its SYN-ACK / data back to the app re-enter on `lo` still marked. xt_TPROXY would then find the
     * app's own (non-transparent) socket in its ESTABLISHED lookup and DROP the packet: every TCP connect hangs
     * while UDP (FakeUDP, unmarked) keeps working. A packet that belongs to an existing local TCP socket is
     * delivered as-is (classic DIVERT); only TCP, since FakeUDP sockets bound to remote addresses would swallow
     * UDP flows. Xray's own packets also get PROXY_MARK cleared in XRAY_TP_OUT as a second guard. */
    if (v6 ? g_tp_sock6 : g_tp_sock4)
        NOP(ipt_append(t, TP_PRE_CHAIN, &SPEC(.in_if = "lo", .proto = IPPROTO_TCP, .sock_match = true, .target = MVT_RETURN)));

    /* Local traffic marked in XRAY_TP_OUT arrives on `lo` with PROXY_MARK: O(1) fast path. */
    static const int protos[2] = { IPPROTO_TCP, IPPROTO_UDP };
    for (int i = 0; i < 2; i++)
        NOP(ipt_append(t, TP_PRE_CHAIN, &SPEC(.in_if = "lo", .proto = protos[i],
                                              .mark_match = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                              .target = MVT_TPROXY, .tproxy_ip = on_ip, .tproxy_port = (uint16_t)port,
                                              .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
    NOP(ipt_append(t, TP_PRE_CHAIN, &SPEC(.in_if = "lo", .target = MVT_RETURN)));

    /* Hotspot ingress jumps: WAN interfaces never enter TP_HS_CHAIN. */
    if (g_tp_tether) {
        for (int i = 0; i < d->nhs; i++)
            NOP(ipt_append(t, TP_PRE_CHAIN, &SPEC(.in_if = d->hs[i], .target = MVT_JUMP, .jump_chain = TP_HS_CHAIN)));
    }
}

static void sync_out_head(ipt_tx *t, int old_web, int new_web, bool root_direct)
{
    ipt_spec rt = SPEC(.owner = true, .uid_lo = 0, .uid_hi = 0, .target = MVT_RETURN);
    if (old_web > 0) {
        ipt_spec old_rep = SPEC(.proto = IPPROTO_TCP, .sport_lo = old_web, .target = MVT_RETURN);
        while (ipt_delete(t, TP_OUT_CHAIN, &old_rep) == 0) {}
    }
    while (ipt_delete(t, TP_OUT_CHAIN, &rt) == 0) {}
    if (new_web > 0) {
        ipt_spec rep = SPEC(.proto = IPPROTO_TCP, .sport_lo = new_web, .target = MVT_RETURN);
        while (ipt_delete(t, TP_OUT_CHAIN, &rep) == 0) {}
    }
    /* Insert root_direct first, then WebUI reply ahead of it at pos 1. */
    if (root_direct) NOP(ipt_insert(t, TP_OUT_CHAIN, 1, &rt));
    if (new_web > 0) {
        ipt_spec rep = SPEC(.proto = IPPROTO_TCP, .sport_lo = new_web, .target = MVT_RETURN);
        NOP(ipt_insert(t, TP_OUT_CHAIN, 1, &rep));
    }
}

static void build_tproxy_mangle(ipt_tx *t, bool v6, int port, const tp_policy *p, const tp_dyn_t *d)
{
    const char *on_ip = v6 ? "::1" : "127.0.0.1";
    const char *const *skip = v6 ? p->skip6 : p->skip4;
    int ns = v6 ? p->n6 : p->n4;

    NOP(ipt_new_chain(t, "XRAY_EXCLUDE_APP"));
    fill_local_chain(t, v6, d);

    /* Hotspot target chain (only jumped to from active hotspot interfaces in TP_PRE_CHAIN). */
    ensure_clean_chain(t, TP_HS_CHAIN);
    if (p->tether) {
        /* Standard kernel DIVERT fast path (docs.kernel.org/networking/tproxy.rst): established
         * transparent TCP sockets skip local/LAN CIDR walking and the TPROXY target altogether. */
        if (v6 ? g_tp_sock6 : g_tp_sock_tr4) {
            ensure_clean_chain(t, TP_DIVERT_CHAIN);
            NOP(ipt_append(t, TP_DIVERT_CHAIN, &SPEC(.target = MVT_MARK, .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
            NOP(ipt_append(t, TP_DIVERT_CHAIN, &SPEC(.target = MVT_ACCEPT)));
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.proto = IPPROTO_TCP, .sock_match = true, .sock_transparent = true,
                                                 .target = MVT_JUMP, .jump_chain = TP_DIVERT_CHAIN)));
        }
        if (v6) {
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "::1/128", .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "fe80::/10", .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "ff00::/8", .target = MVT_RETURN)));
        } else {
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "127.0.0.0/8", .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "224.0.0.0/4", .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = "255.255.255.255/32", .target = MVT_RETURN)));
        }
        NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = TP_LOCAL_CHAIN)));
        NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.proto = IPPROTO_UDP, .dport_lo = 500, .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.proto = IPPROTO_UDP, .dport_lo = 4500, .target = MVT_RETURN)));
        static const int protos[2] = { IPPROTO_UDP, IPPROTO_TCP };
        for (int i = 0; i < 2; i++)
            NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.proto = protos[i], .dport_lo = 53,
                                                 .target = MVT_TPROXY, .tproxy_ip = on_ip, .tproxy_port = (uint16_t)port,
                                                 .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
        if (!v6 || p->ipv6) {
            for (int i = 0; i < ns; i++) {
                if (v6 && !strcmp(skip[i], "::ffff:0:0/96")) continue;
                NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.dst = skip[i], .target = MVT_RETURN)));
            }
            for (int i = 0; i < 2; i++)
                NOP(ipt_append(t, TP_HS_CHAIN, &SPEC(.proto = protos[i],
                                                     .target = MVT_TPROXY, .tproxy_ip = on_ip, .tproxy_port = (uint16_t)port,
                                                     .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
        }
    }

    fill_pre_chain(t, v6, port, g_tp_web_port, d);

    /* Outgoing local traffic chain (mangle/OUTPUT). */
    ensure_clean_chain(t, TP_OUT_CHAIN);
    /* 1. Xray self bypass (both uid and gid: protects kernels < 4.3 without ambient caps too). PROXY_MARK is
     *    cleared first: with tcp_fwmark_accept the sockets Xray accepted carry it (see fill_pre_chain). */
    NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.owner = true, .uid_lo = MV_XRAY_UID, .uid_hi = MV_XRAY_UID,
                                          .target = MVT_MARK, .set_mark = 0, .set_mask = PROXY_MARK)));
    NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.owner = true, .uid_lo = MV_XRAY_UID, .uid_hi = MV_XRAY_UID, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.gid_owner = true, .gid_lo = MV_XRAY_BPF_GID, .gid_hi = MV_XRAY_BPF_GID,
                                          .target = MVT_MARK, .set_mark = 0, .set_mask = PROXY_MARK)));
    NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.gid_owner = true, .gid_lo = MV_XRAY_BPF_GID, .gid_hi = MV_XRAY_BPF_GID, .target = MVT_RETURN)));
    /* Fast path: a flow already classified "proxy" keeps PROXY_MARK in ONE bit of its connmark (masked
     * save/restore, the rest of the connmark is never touched). Its later packets stop after 2 rules instead of
     * walking the ~40-rule classifier. A ROM that rewrites the whole connmark only makes that flow be
     * classified again: never a leak, never a break. */
    bool cm = v6 ? g_tp_cm6 : g_tp_cm4;
    if (cm) {
        /* 2-bit connmark fast path: cached bypass flows (bit 29, ctmark only) and cached proxy flows (bit 30). */
        NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.connmark_match = true, .connmark_val = TP_BYPASS_MARK, .connmark_mask = TP_BYPASS_MARK,
                                              .target = MVT_RETURN)));
        /* only when the packet has no PROXY_MARK yet: a socket that set it itself (the self-test) keeps it */
        NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.mark_match = true, .mark_inv = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                              .target = MVT_CONNMARK, .cm_mode = MV_CM_RESTORE,
                                              .cm_ctmask = PROXY_MARK, .cm_nfmask = PROXY_MARK)));
        NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.mark_match = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                              .target = MVT_RETURN)));
    }
    ensure_clean_chain(t, TP_CLS_CHAIN);
    NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = TP_CLS_CHAIN)));
    if (cm) {
        NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.mark_match = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                              .target = MVT_CONNMARK, .cm_mode = MV_CM_SAVE,
                                              .cm_ctmask = PROXY_MARK, .cm_nfmask = PROXY_MARK)));
        NOP(ipt_append(t, TP_OUT_CHAIN, &SPEC(.mark_match = true, .mark_inv = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                              .target = MVT_CONNMARK, .cm_mode = MV_CM_SET,
                                              .cm_ctmark = TP_BYPASS_MARK, .cm_ctmask = TP_BYPASS_MARK)));
    }
    /* 2. Per-app exclusions (exclude.c). */
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = "XRAY_EXCLUDE_APP")));
    /* 3. Interface exclusions & networkMode BEFORE DNS capture so non-proxied networks keep native DNS. */
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.out_if = "lo", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.out_if = "ipsec+", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.out_if = "v4-ipsec+", .target = MVT_RETURN)));
    for (int i = 0; i < p->n_bypass; i++)
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.out_if = p->bypass[i], .target = MVT_RETURN)));
    if (p->mode == 1) {
        for (int i = 0; i < p->n_mobile; i++)
            NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.out_if = p->mobile[i], .target = MVT_RETURN)));
    } else if (p->mode == 2) {
        ensure_clean_chain(t, TP_NET_CHAIN);
        for (int i = 0; i < p->n_mobile; i++)
            NOP(ipt_append(t, TP_NET_CHAIN, &SPEC(.out_if = p->mobile[i], .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_NET_CHAIN, &SPEC(.target = MVT_ACCEPT)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = TP_NET_CHAIN)));
    }
    /* 4. Radio/IMS, 464xlat clatd, tethering dnsmasq (when allowTether is off), and IPSec/VoWiFi. */
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.owner = true, .uid_lo = AID_RADIO_UID, .uid_hi = AID_RADIO_UID, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.owner = true, .uid_lo = AID_CLAT_UID, .uid_hi = AID_CLAT_UID, .target = MVT_RETURN)));
    if (!p->tether)
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.owner = true, .uid_lo = AID_TETHER_DNS, .uid_hi = AID_TETHER_DNS, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = IPPROTO_UDP, .dport_lo = 500, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = IPPROTO_UDP, .dport_lo = 4500, .target = MVT_RETURN)));
    /* 5. Loopback, link-local, multicast and own-device IPs BEFORE :53 capture. */
    if (v6) {
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "::1/128", .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "fe80::/10", .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "ff00::/8", .target = MVT_RETURN)));
    } else {
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "127.0.0.0/8", .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "224.0.0.0/4", .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = "255.255.255.255/32", .target = MVT_RETURN)));
    }
    NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = TP_LOCAL_CHAIN)));
    /* 6. DNS :53 capture (both v4 and v6, ahead of private LAN CIDR bypass). */
    static const int dprotos[2] = { IPPROTO_UDP, IPPROTO_TCP };
    for (int i = 0; i < 2; i++) {
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = dprotos[i], .dport_lo = 53,
                                              .target = MVT_MARK, .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = dprotos[i], .dport_lo = 53, .target = MVT_RETURN)));
    }
    /* 7. General TCP/UDP marking (for IPv6, only when enableIPv6 is on; otherwise filter/OUTPUT rejects non-DNS IPv6). */
    if (!v6 || p->ipv6) {
        for (int i = 0; i < ns; i++) {
            if (v6 && !strcmp(skip[i], "::ffff:0:0/96")) continue;
            NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.dst = skip[i], .target = MVT_RETURN)));
        }
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = IPPROTO_TCP, .target = MVT_MARK, .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
        NOP(ipt_append(t, TP_CLS_CHAIN, &SPEC(.proto = IPPROTO_UDP, .target = MVT_MARK, .set_mark = PROXY_MARK, .set_mask = PROXY_MARK)));
    }

    sync_out_head(t, 0, g_tp_web_port, g_tp_root_direct);

    ipt_spec jpre = SPEC(.target = MVT_JUMP, .jump_chain = TP_PRE_CHAIN);
    ipt_spec jout = SPEC(.target = MVT_JUMP, .jump_chain = TP_OUT_CHAIN);
    while (ipt_delete(t, "PREROUTING", &jpre) == 0) {}
    while (ipt_delete(t, "OUTPUT", &jout) == 0) {}
    NOP(ipt_insert(t, "PREROUTING", 1, &jpre));
    NOP(ipt_append(t, "OUTPUT", &jout));

    if (p->tether && ipt_probe_target(v6 ? AF_INET6 : AF_INET, "TCPMSS", 0, 0) >= 0) {
        ensure_clean_chain(t, TP_MSS_CHAIN);
        NOP(ipt_append(t, TP_MSS_CHAIN, &SPEC(.proto = IPPROTO_TCP, .tcp_flags_mask = 6, .tcp_flags_cmp = 2,
                                              .target = MVT_TCPMSS, .mss = MV_TCPMSS_PMTU)));
        ipt_spec jmss = SPEC(.target = MVT_JUMP, .jump_chain = TP_MSS_CHAIN);
        while (ipt_delete(t, "FORWARD", &jmss) == 0) {}
        while (ipt_delete(t, "POSTROUTING", &jmss) == 0) {}
        NOP(ipt_insert(t, "FORWARD", 1, &jmss));
        NOP(ipt_insert(t, "POSTROUTING", 1, &jmss));
    }
}

/* Stealth + anti-spoofing + loop guard in filter/INPUT: reject any non-TPROXY packet
 * (i.e. lacking PROXY_MARK) addressed directly to the TPROXY listener port. */
static void add_input_guard(ipt_tx *t, int port)
{
    ensure_clean_chain(t, TP_IN_CHAIN);
    NOP(ipt_append(t, TP_IN_CHAIN, &SPEC(.proto = IPPROTO_TCP, .dport_lo = port,
                                         .mark_match = true, .mark_inv = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                         .target = MVT_REJECT, .reject_with = MVR_TCP_RESET)));
    NOP(ipt_append(t, TP_IN_CHAIN, &SPEC(.proto = IPPROTO_UDP, .dport_lo = port,
                                         .mark_match = true, .mark_inv = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK,
                                         .target = MVT_REJECT)));
    ipt_spec jin = SPEC(.target = MVT_JUMP, .jump_chain = TP_IN_CHAIN);
    while (ipt_delete(t, "INPUT", &jin) == 0) {}
    NOP(ipt_insert(t, "INPUT", 1, &jin));
}

/* When enableIPv6 is off: reject non-DNS IPv6 TCP/UDP with ICMPv6 No Route so Happy Eyeballs
 * falls back to IPv4 in < 1 ms, while preserving ICMPv6 NDP/RS/RA/NS/NA and Xray's own IPv6 egress. */
static void add_v6_block_filter(ipt_tx *t, const tp_policy *p, bool dns6_tproxied)
{
    NOP(ipt_new_chain(t, "XRAY_EXCLUDE_APP"));
    ensure_clean_chain(t, TP_V6BLK_CHAIN);
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.owner = true, .uid_lo = MV_XRAY_UID, .uid_hi = MV_XRAY_UID, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.gid_owner = true, .gid_lo = MV_XRAY_BPF_GID, .gid_hi = MV_XRAY_BPF_GID, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.target = MVT_JUMP, .jump_chain = "XRAY_EXCLUDE_APP")));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = "lo", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = "ipsec+", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = "v4-ipsec+", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.dst = "::1/128", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.dst = "fe80::/10", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.dst = "ff00::/8", .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.owner = true, .uid_lo = AID_RADIO_UID, .uid_hi = AID_RADIO_UID, .target = MVT_RETURN)));
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.owner = true, .uid_lo = AID_CLAT_UID, .uid_hi = AID_CLAT_UID, .target = MVT_RETURN)));
    for (int i = 0; i < p->n_bypass; i++)
        NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = p->bypass[i], .target = MVT_RETURN)));
    /* Let kernel ICMPv6 Neighbor Discovery / SLAAC through; fake_icmp handles Echo Request (128). */
    NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.proto = IPPROTO_ICMPV6, .target = MVT_RETURN)));
    /* Marked IPv6 DNS queries (:53) are routed to lo -> Xray dns-out: let them reach loopback. */
    if (dns6_tproxied) {
        NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.mark_match = true, .mark_val = PROXY_MARK, .mark_mask = PROXY_MARK, .target = MVT_RETURN)));
    }
    if (p->mode == 1) {
        for (int i = 0; i < p->n_mobile; i++)
            NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = p->mobile[i], .target = MVT_RETURN)));
        NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.target = MVT_REJECT, .reject_with = MVR_6_NO_ROUTE)));
    } else if (p->mode == 2) {
        for (int i = 0; i < p->n_mobile; i++)
            NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.out_if = p->mobile[i], .target = MVT_REJECT, .reject_with = MVR_6_NO_ROUTE)));
    } else {
        NOP(ipt_append(t, TP_V6BLK_CHAIN, &SPEC(.target = MVT_REJECT, .reject_with = MVR_6_NO_ROUTE)));
    }
    ipt_spec jblk = SPEC(.target = MVT_JUMP, .jump_chain = TP_V6BLK_CHAIN);
    while (ipt_delete(t, "OUTPUT", &jblk) == 0) {}
    NOP(ipt_append(t, "OUTPUT", &jblk));

    /* Also block forwarded IPv6 from hotspot clients when IPv6 is disabled. */
    ensure_clean_chain(t, TP_FWD_CHAIN);
    NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.target = MVT_REJECT, .reject_with = MVR_6_NO_ROUTE)));
    ipt_spec jfwd = SPEC(.target = MVT_JUMP, .jump_chain = TP_FWD_CHAIN);
    while (ipt_delete(t, "FORWARD", &jfwd) == 0) {}
    NOP(ipt_insert(t, "FORWARD", 1, &jfwd));
}

/* ====================================== live address / hotspot monitor === */

static void ensure_tproxy_hooks_and_rules_locked(void)
{
    if (!nl_rule_exists(AF_INET, TP_PREF, true, PROXY_MARK, TP_TABLE)) {
        (void)nl_route_add_local_default(AF_INET, TP_TABLE);
        tp_mark_rule(AF_INET, true);
        log_msg("tproxy: restored missing IPv4 policy rule (pref %d -> table %d)", TP_PREF, TP_TABLE);
    }
    if (g_tp_have6 && !nl_rule_exists(AF_INET6, TP_PREF, true, PROXY_MARK, TP_TABLE)) {
        (void)nl_route_add_local_default(AF_INET6, TP_TABLE);
        tp_mark_rule(AF_INET6, true);
        log_msg("tproxy: restored missing IPv6 policy rule (pref %d -> table %d)", TP_PREF, TP_TABLE);
    }
    for (int f = 0; f < 2; f++) {
        if (f && !g_tp_have6) continue;
        int fam = f ? AF_INET6 : AF_INET;
        ipt_tx *t = ipt_tx_begin(fam, "mangle");
        if (!t) continue;
        ipt_spec jpre = SPEC(.target = MVT_JUMP, .jump_chain = TP_PRE_CHAIN);
        ipt_spec jout = SPEC(.target = MVT_JUMP, .jump_chain = TP_OUT_CHAIN);
        bool dirty = false;
        if (ipt_check(t, "PREROUTING", &jpre) != 0) { NOP(ipt_insert(t, "PREROUTING", 1, &jpre)); dirty = true; }
        if (ipt_check(t, "OUTPUT", &jout) != 0) { NOP(ipt_append(t, "OUTPUT", &jout)); dirty = true; }
        if (dirty) {
            if (ipt_tx_commit(t) == 0)
                log_msg("tproxy: restored missing %s mangle hooks", f ? "v6" : "v4");
        } else {
            ipt_tx_abort(t);
        }
    }
}

static void refresh_dynamic_locked(void)
{
    if (!g_tp_active) return;
    ensure_tproxy_hooks_and_rules_locked();
    tp_dyn_t cur;
    collect_dyn(&cur);

    if (g_tp_tether) {
        for (int i = 0; i < cur.nhs; i++) {
            unsigned hidx = if_nametoindex(cur.hs[i]);
            if (hidx) tether_scrub_offload_tc(hidx);
        }
    }

    bool v4_changed = cur.n4 != g_dyn.n4 || memcmp(cur.v4, g_dyn.v4, (size_t)cur.n4 * sizeof cur.v4[0]) != 0;
    bool v6_changed = cur.n6 != g_dyn.n6 || memcmp(cur.v6, g_dyn.v6, (size_t)cur.n6 * sizeof cur.v6[0]) != 0;
    bool hs_changed = cur.nhs != g_dyn.nhs || memcmp(cur.hs, g_dyn.hs, (size_t)cur.nhs * sizeof cur.hs[0]) != 0;
    bool rt_changed = cur.nrt != g_dyn.nrt || memcmp(cur.rt, g_dyn.rt, (size_t)cur.nrt * sizeof cur.rt[0]) != 0;

    if (v4_changed || hs_changed) {
        ipt_tx *t = ipt_tx_begin(AF_INET, "mangle");
        if (t) {
            if (v4_changed) fill_local_chain(t, false, &cur);
            if (hs_changed) fill_pre_chain(t, false, g_tp_port, g_tp_web_port, &cur);
            int rc = ipt_tx_commit(t);
            if (rc < 0) log_msg("tproxy: v4 dynamic sync failed: %s", strerror(-rc));
        }
    }
    if (g_tp_have6 && (v6_changed || hs_changed)) {
        ipt_tx *t = ipt_tx_begin(AF_INET6, "mangle");
        if (t) {
            if (v6_changed) fill_local_chain(t, true, &cur);
            if (hs_changed) fill_pre_chain(t, true, g_tp_port, g_tp_web_port, &cur);
            int rc = ipt_tx_commit(t);
            if (rc < 0) log_msg("tproxy: v6 dynamic sync failed: %s", strerror(-rc));
        }
    }
    if (g_tp_tether && rt_changed) tp_reply_sync(&cur);
    if (hs_changed && g_tp_tether) log_msg("tproxy: hotspot interfaces attached: %d", cur.nhs);
    g_dyn = cur;
}

/* Driven by the shared netlink thread of iface.c (link / address / route changes, plus a ~1 min safety tick). */
void tproxy_net_event(void)
{
    pthread_mutex_lock(&g_tp_mu);
    refresh_dynamic_locked();
    pthread_mutex_unlock(&g_tp_mu);
}

/* ==================================================== self-test === */

/* true once a TCP socket is LISTENing on `port` (any address, v4 or v6 table). */
static bool tcp_listening(int port)
{
    static const char *files[2] = { "/proc/net/tcp", "/proc/net/tcp6" };
    char want[8];
    snprintf(want, sizeof want, ":%04X", port);
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(files[i], "re");
        if (!f) continue;
        char line[512], local[80], rem[80], st[8];
        bool hit = false;
        if (!fgets(line, sizeof line, f)) { fclose(f); continue; }        /* header */
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "%*s %79s %79s %7s", local, rem, st) != 3) continue;
            size_t l = strlen(local);
            if (l > 5 && !strcmp(local + l - 5, want) && !strcmp(st, "0A")) { hit = true; break; }
        }
        fclose(f);
        if (hit) return true;
    }
    return false;
}

/* One TCP connect from the daemon, forced through the TPROXY path by putting PROXY_MARK on the socket itself
 * (so networkMode / LAN / exclusion rules cannot send it direct). Xray accepts it locally, whatever happens
 * upstream, so success proves the whole local path: OUTPUT mark -> table 100 -> lo -> TPROXY -> Xray, and the
 * SYN-ACK back to the app (the tcp_fwmark_accept trap). The target is TEST-NET-1: Xray's geoip:private rule
 * sends it direct, where it quietly goes nowhere. 0 = ok, -1 = failed. */
static int tcp_probe_once(int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    uint32_t mark = PROXY_MARK;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) != 0) { close(fd); return -1; }
    /* Bound to loopback: with no source the kernel would pick the destination itself for a `local` route, and
     * Xray's SYN-ACK to that non-local address would leave through the real network instead of coming back. */
    struct sockaddr_in lo = { .sin_family = AF_INET };
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&lo, sizeof lo) != 0) { close(fd); return -1; }
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9) };
    inet_pton(AF_INET, "192.0.2.1", &sa.sin_addr);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd p = { fd, POLLOUT, 0 };
        int pr;
        do pr = poll(&p, 1, timeout_ms); while (pr < 0 && errno == EINTR);
        int err = 0; socklen_t el = sizeof err;
        rc = (pr > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) ? 0 : -1;
    } else if (rc != 0) rc = -1;
    close(fd);
    return rc;
}

/* true once a UDP socket is bound on `port` (any address, v4 or v6 table). */
static bool udp_listening(int port)
{
    static const char *files[2] = { "/proc/net/udp", "/proc/net/udp6" };
    char want[8];
    snprintf(want, sizeof want, ":%04X", port);
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(files[i], "re");
        if (!f) continue;
        char line[512], local[80], rem[80], st[8];
        bool hit = false;
        if (!fgets(line, sizeof line, f)) { fclose(f); continue; }
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "%*s %79s %79s %7s", local, rem, st) != 3) continue;
            size_t l = strlen(local);
            if (l > 5 && !strcmp(local + l - 5, want)) { hit = true; break; }
        }
        fclose(f);
        if (hit) return true;
    }
    return false;
}

int tproxy_selftest(int port)
{
    int64_t t0 = u_mono_ms();
    while (!tcp_listening(port) || !udp_listening(port)) {
        if (u_mono_ms() - t0 > 4000) {
            log_msg("tproxy self-test: listener incomplete on :%d (tcp=%d udp=%d)", port, tcp_listening(port), udp_listening(port));
            return -1;
        }
        u_msleep(50);
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        int64_t t1 = u_mono_ms();
        if (tcp_probe_once(2500) == 0) {
            log_msg("tproxy self-test: TCP reached Xray in %lld ms", (long long)(u_mono_ms() - t1));
            return 0;
        }
    }
    log_msg("tproxy self-test: a marked TCP connection never reached Xray");
    return -1;
}

/* ==================================================== public lifecycle === */

int tproxy_apply(int port, const tp_policy *p)
{
    if (port <= 0 || port > 65535 || !p) return 1;
    int rev4 = ipt_probe_target(AF_INET, "TPROXY", 0, 1);
    if (rev4 < 0) {
        log_msg("tproxy: kernel lacks IPv4 xt_TPROXY (%s), switch Root engine to TUN", strerror(-rev4));
        return 1;
    }
    int rev6 = ipt_probe_target(AF_INET6, "TPROXY", 1, 1);
    bool have6 = rev6 >= 0;
    if (p->ipv6 && !have6)
        log_msg("tproxy: kernel lacks IPv6 xt_TPROXY (%s), IPv6 traffic will be blocked", strerror(-rev6));

    tproxy_clear();
    sync_exclude_apps();
    loosen_rpf_for_tproxy();

    pthread_mutex_lock(&g_tp_mu);
    g_tp_cm4 = ipt_probe_target(AF_INET, "CONNMARK", 1, 1) >= 0 && ipt_probe_match(AF_INET, "connmark", 1, 1) >= 0;
    g_tp_cm6 = have6 && ipt_probe_target(AF_INET6, "CONNMARK", 1, 1) >= 0 && ipt_probe_match(AF_INET6, "connmark", 1, 1) >= 0;
    g_tp_sock4 = ipt_probe_match(AF_INET, "socket", 0, 3) >= 0;
    g_tp_sock_tr4 = ipt_probe_match(AF_INET, "socket", 1, 3) >= 0;
    g_tp_sock6 = have6 && ipt_probe_match(AF_INET6, "socket", 1, 3) >= 0;
    g_tp_port = port;
    g_tp_ipv6 = p->ipv6;
    g_tp_tether = p->tether;
    g_tp_have6 = have6;
    g_tp_root_direct = false;
    g_tp_web_port = webui_port();
    g_tp_nbypass = 0;
    for (int i = 0; i < p->n_bypass && g_tp_nbypass < 8; i++)
        snprintf(g_tp_bypass[g_tp_nbypass++], IF_NAMESIZE, "%.*s", IF_NAMESIZE - 1, p->bypass[i]);

    collect_dyn(&g_dyn);

    /* Policy routing: table 100 -> `local default dev lo` */
    int r4 = nl_route_add_local_default(AF_INET, TP_TABLE);
    if (r4 < 0) {
        pthread_mutex_unlock(&g_tp_mu);
        log_msg("tproxy: cannot add IPv4 local route in table %d: %s", TP_TABLE, strerror(-r4));
        return 1;
    }
    tp_mark_rule(AF_INET, true);

    ipt_tx *t = ipt_tx_begin(AF_INET, "mangle");
    if (!t) {
        NOP(nl_route_flush_table(AF_INET, TP_TABLE));
        pthread_mutex_unlock(&g_tp_mu);
        tproxy_clear();
        log_msg("tproxy: iptables mangle table unavailable");
        return 1;
    }
    build_tproxy_mangle(t, false, port, p, &g_dyn);
    int rc = ipt_tx_commit(t);
    if (rc < 0) {
        NOP(nl_route_flush_table(AF_INET, TP_TABLE));
        pthread_mutex_unlock(&g_tp_mu);
        tproxy_clear();
        log_msg("tproxy: v4 mangle commit failed: %s", strerror(-rc));
        return 1;
    }

    if ((t = ipt_tx_begin(AF_INET, "filter"))) {
        add_input_guard(t, port);
        /* Prevent unproxied TCP/UDP forwarding for hotspot clients when tethering is proxied. */
        if (p->tether) {
            ensure_clean_chain(t, TP_FWD_CHAIN);
            for (int i = 0; i < p->n4; i++)
                NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.dst = p->skip4[i], .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.proto = IPPROTO_TCP, .target = MVT_REJECT, .reject_with = MVR_TCP_RESET)));
            NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.proto = IPPROTO_UDP, .target = MVT_REJECT)));
            ipt_spec jfwd = SPEC(.target = MVT_JUMP, .jump_chain = TP_FWD_CHAIN);
            while (ipt_delete(t, "FORWARD", &jfwd) == 0) {}
            NOP(ipt_insert(t, "FORWARD", 1, &jfwd));
        }
        rc = ipt_tx_commit(t);
        if (rc < 0) log_msg("tproxy: v4 filter commit failed: %s", strerror(-rc));
    }

    /* IPv6: when xt_TPROXY v6 exists, mangle always intercepts :53 DNS (even with enableIPv6 off,
     * so IPv6-DNS-only networks still resolve A records via Xray dns-out). */
    bool dns6_ok = false;
    if (have6 && nl_route_add_local_default(AF_INET6, TP_TABLE) == 0) {
        tp_mark_rule(AF_INET6, true);
        if ((t = ipt_tx_begin(AF_INET6, "mangle"))) {
            build_tproxy_mangle(t, true, port, p, &g_dyn);
            rc = ipt_tx_commit(t);
            if (rc == 0) dns6_ok = true;
            else log_msg("tproxy: v6 mangle commit failed: %s", strerror(-rc));
        }
    }
    g_tp_have6 = dns6_ok;

    if ((t = ipt_tx_begin(AF_INET6, "filter"))) {
        if (dns6_ok) add_input_guard(t, port);
        if (!p->ipv6) add_v6_block_filter(t, p, dns6_ok);
        else if (p->tether) {
            ensure_clean_chain(t, TP_FWD_CHAIN);
            for (int i = 0; i < p->n6; i++)
                NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.dst = p->skip6[i], .target = MVT_RETURN)));
            NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.proto = IPPROTO_TCP, .target = MVT_REJECT, .reject_with = MVR_TCP_RESET)));
            NOP(ipt_append(t, TP_FWD_CHAIN, &SPEC(.proto = IPPROTO_UDP, .target = MVT_REJECT, .reject_with = MVR_6_NO_ROUTE)));
            ipt_spec jfwd = SPEC(.target = MVT_JUMP, .jump_chain = TP_FWD_CHAIN);
            while (ipt_delete(t, "FORWARD", &jfwd) == 0) {}
            NOP(ipt_insert(t, "FORWARD", 1, &jfwd));
        }
        rc = ipt_tx_commit(t);
        if (rc < 0) log_msg("tproxy: v6 filter commit failed: %s", strerror(-rc));
    }

    if (p->tether) {
        for (int i = 0; i < g_dyn.nhs; i++) {
            unsigned hidx = if_nametoindex(g_dyn.hs[i]);
            if (hidx) tether_scrub_offload_tc(hidx);
        }
        tp_reply_sync(&g_dyn);
    }
    g_tp_active = true;
    log_msg("tproxy: applied on port %d (v4 rev%d, v6 %s, local v4=%d v6=%d, hotspot=%d, connmark v4=%d v6=%d, divert v4=%d v6=%d)",
            port, rev4, dns6_ok ? (p->ipv6 ? "enabled" : "dns-only") : "off",
            g_dyn.n4, g_dyn.n6, g_dyn.nhs, g_tp_cm4, g_tp_cm6, g_tp_sock_tr4, g_tp_sock6);
    pthread_mutex_unlock(&g_tp_mu);

    iface_monitor_ensure();                     /* address / hotspot changes arrive through it */
    return 0;
}

void tproxy_webui_sync(int port)
{
    pthread_mutex_lock(&g_tp_mu);
    if (!g_tp_active || port == g_tp_web_port) {
        pthread_mutex_unlock(&g_tp_mu);
        return;
    }
    int old = g_tp_web_port;
    g_tp_web_port = port;
    for (int f = 0; f < 2; f++) {
        if (f && !g_tp_have6) continue;
        ipt_tx *t = ipt_tx_begin(f ? AF_INET6 : AF_INET, "mangle");
        if (!t) continue;
        sync_out_head(t, old, port, g_tp_root_direct);
        fill_pre_chain(t, f != 0, g_tp_port, port, &g_dyn);
        (void)ipt_tx_commit(t);
    }
    pthread_mutex_unlock(&g_tp_mu);
}

void tproxy_root_direct(bool on)
{
    pthread_mutex_lock(&g_tp_mu);
    if (!g_tp_active || g_tp_root_direct == on) {
        pthread_mutex_unlock(&g_tp_mu);
        return;
    }
    g_tp_root_direct = on;
    for (int f = 0; f < 2; f++) {
        if (f && !g_tp_have6) continue;
        ipt_tx *t = ipt_tx_begin(f ? AF_INET6 : AF_INET, "mangle");
        if (!t) continue;
        sync_out_head(t, g_tp_web_port, g_tp_web_port, on);
        (void)ipt_tx_commit(t);
    }
    pthread_mutex_unlock(&g_tp_mu);
}

void tproxy_clear(void)
{
    pthread_mutex_lock(&g_tp_mu);
    bool was_active = g_tp_active;
    g_tp_active = false;
    g_tp_have6 = false;
    g_tp_root_direct = false;
    g_tp_web_port = 0;
    memset(&g_dyn, 0, sizeof g_dyn);

    for (int f = 0; f < 2; f++) {
        int fam = f ? AF_INET6 : AF_INET;
        ipt_tx *t = ipt_tx_begin(fam, "mangle");
        if (t) {
            drop_hook_chain(t, "PREROUTING", TP_PRE_CHAIN);
            drop_hook_chain(t, "OUTPUT", TP_OUT_CHAIN);
            drop_hook_chain(t, "FORWARD", TP_MSS_CHAIN);
            drop_hook_chain(t, "POSTROUTING", TP_MSS_CHAIN);
            NOP(ipt_flush_chain(t, TP_CLS_CHAIN));   NOP(ipt_delete_chain(t, TP_CLS_CHAIN));
            NOP(ipt_flush_chain(t, TP_HS_CHAIN));    NOP(ipt_delete_chain(t, TP_HS_CHAIN));
            NOP(ipt_flush_chain(t, TP_DIVERT_CHAIN)); NOP(ipt_delete_chain(t, TP_DIVERT_CHAIN));
            NOP(ipt_flush_chain(t, TP_NET_CHAIN));   NOP(ipt_delete_chain(t, TP_NET_CHAIN));
            NOP(ipt_flush_chain(t, TP_LOCAL_CHAIN)); NOP(ipt_delete_chain(t, TP_LOCAL_CHAIN));
            (void)ipt_tx_commit(t);
        }
        if ((t = ipt_tx_begin(fam, "filter"))) {
            drop_hook_chain(t, "INPUT", TP_IN_CHAIN);
            drop_hook_chain(t, "OUTPUT", TP_V6BLK_CHAIN);
            drop_hook_chain(t, "FORWARD", TP_FWD_CHAIN);
            (void)ipt_tx_commit(t);
        }
        tp_mark_rule(fam, false);
        nl_rule rrep = NL_RULE(fam); rrep.pref = TP_REPLY_PREF;
        nl_rule_del_all(&rrep);
    }
    NOP(nl_route_flush_table(AF_INET, TP_REPLY_TABLE));
    NOP(nl_route_flush_table(AF_INET6, TP_REPLY_TABLE));
    if (was_active) {
        NOP(nl_route_flush_table(AF_INET, TP_TABLE));
        NOP(nl_route_flush_table(AF_INET6, TP_TABLE));
    }
    pthread_mutex_unlock(&g_tp_mu);
}
