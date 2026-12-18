//go:build android

package net

import (
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	androidUIDCacheTTL = 3 * time.Second
	androidUIDCacheMax = 4096
)

type androidUIDCacheEntry struct {
	uid     int
	found   bool
	expires time.Time
}

var (
	androidUIDCacheMu sync.Mutex
	androidUIDCache   = make(map[string]androidUIDCacheEntry)
)

func init() {
	RegisterAndroidProcessFinder(findProcessByUID)
}

func findProcessByUID(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
	ip := net.ParseIP(srcIP)
	if ip == nil {
		return 0, "", "", errors.New("invalid source address: ", srcIP)
	}
	// Traffic of tethering clients is not from this machine: it has no owner app here.
	if local, err := IsLocal(ip); err == nil && !local {
		return 0, "", "", ErrNotLocal
	}

	appSock := os.Getenv("MV_UID_SOCK")

	key := network + "|" + ip.String() + "|" + strconv.Itoa(int(srcPort))
	if appSock != "" || (destIP != "" && destPort != 0) {
		key += "|" + destIP + "|" + strconv.Itoa(int(destPort))
	}
	now := time.Now()

	androidUIDCacheMu.Lock()
	entry, ok := androidUIDCache[key]
	androidUIDCacheMu.Unlock()

	if !ok || now.After(entry.expires) {
		var uid int
		var found bool
		var err error
		if appSock != "" {
			uid, err = appUIDLookup(appSock, network, ip.String(), srcPort, destIP, destPort)
			found = uid >= 0
		} else {
			// Fast path: O(1) kernel NETLINK_SOCK_DIAG 5-tuple lookup (~15 us vs scanning thousands of /proc/net lines).
			if dst := net.ParseIP(destIP); dst != nil && destPort != 0 {
				uid, found, _ = sockDiagUIDLookup(network, ip, srcPort, dst, destPort)
			}
			// Fallback: unconnected wildcard UDP sockets or kernels without CONFIG_INET_DIAG.
			if !found {
				uid, found, err = procNetUIDLookup("/proc/net", network, ip, srcPort)
			}
		}
		if err != nil {
			return 0, "", "", err
		}
		entry = androidUIDCacheEntry{uid: uid, found: found, expires: now.Add(androidUIDCacheTTL)}
		androidUIDCacheMu.Lock()
		if len(androidUIDCache) >= androidUIDCacheMax {
			androidUIDCache = make(map[string]androidUIDCacheEntry)
		}
		androidUIDCache[key] = entry
		androidUIDCacheMu.Unlock()
	}

	if !entry.found {
		return -1, "-1", "", nil
	}
	pid := -1
	if entry.uid == os.Getuid() {
		pid = os.Getpid()
	}
	return pid, strconv.Itoa(entry.uid), "", nil
}
