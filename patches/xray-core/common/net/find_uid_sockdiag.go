//go:build linux || android

package net

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

const (
	nlProtocolSockDiag = 4  // NETLINK_SOCK_DIAG
	sockDiagByFamily   = 20 // SOCK_DIAG_BY_FAMILY
	inetDiagNocoarse   = 0xffffffff
)

// struct inet_diag_sockid (48 bytes, big-endian ports & addresses)
type inetDiagSockID struct {
	sport  [2]byte
	dport  [2]byte
	src    [16]byte
	dst    [16]byte
	ifIdx  uint32
	cookie [2]uint32
}

// struct inet_diag_req_v2 (56 bytes)
type inetDiagReqV2 struct {
	family   uint8
	protocol uint8
	ext      uint8
	pad      uint8
	states   uint32
	id       inetDiagSockID
}

// struct inet_diag_msg (72 bytes)
type inetDiagMsg struct {
	family  uint8
	state   uint8
	timer   uint8
	retrans uint8
	id      inetDiagSockID
	expires uint32
	rqueue  uint32
	wqueue  uint32
	uid     uint32
	inode   uint32
}

// sockDiagUIDLookup performs an O(1) kernel socket-table hash lookup via NETLINK_SOCK_DIAG
// for the exact 5-tuple (or connected socket). Falls back cleanly (found=false, err=nil)
// when the socket is unconnected wildcard UDP or NETLINK_SOCK_DIAG is restricted/unavailable.
func sockDiagUIDLookup(network string, srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (int, bool, error) {
	if srcPort == 0 || dstPort == 0 || srcIP == nil || dstIP == nil {
		return 0, false, nil
	}
	var proto uint8
	switch network {
	case "tcp":
		proto = syscall.IPPROTO_TCP
	case "udp":
		proto = syscall.IPPROTO_UDP
	default:
		return 0, false, nil
	}

	s4, d4 := srcIP.To4(), dstIP.To4()
	s16, d16 := srcIP.To16(), dstIP.To16()
	if s16 == nil || d16 == nil {
		return 0, false, nil
	}

	if s4 != nil && d4 != nil {
		if uid, ok := querySockDiagOnce(syscall.AF_INET, proto, s4, srcPort, d4, dstPort); ok {
			return uid, true, nil
		}
		// Android dual-stack apps commonly bind/connect IPv4 over AF_INET6 (::ffff:a.b.c.d).
		if uid, ok := querySockDiagOnce(syscall.AF_INET6, proto, s16, srcPort, d16, dstPort); ok {
			return uid, true, nil
		}
		return 0, false, nil
	}

	if s4 == nil && d4 == nil {
		if uid, ok := querySockDiagOnce(syscall.AF_INET6, proto, s16, srcPort, d16, dstPort); ok {
			return uid, true, nil
		}
	}
	return 0, false, nil
}

func querySockDiagOnce(family uint8, proto uint8, src []byte, srcPort uint16, dst []byte, dstPort uint16) (int, bool) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, nlProtocolSockDiag)
	if err != nil {
		return 0, false
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Usec: 150000} // 150 ms safety cap
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	const hdrLen = syscall.NLMSG_HDRLEN
	const reqLen = int(unsafe.Sizeof(inetDiagReqV2{}))
	const totalLen = hdrLen + reqLen

	var pkt [totalLen]byte
	native := binary.NativeEndian
	native.PutUint32(pkt[0:4], uint32(totalLen))
	native.PutUint16(pkt[4:6], sockDiagByFamily)
	native.PutUint16(pkt[6:8], syscall.NLM_F_REQUEST)
	native.PutUint32(pkt[8:12], 1)
	native.PutUint32(pkt[12:16], 0)

	var req inetDiagReqV2
	req.family = family
	req.protocol = proto
	// Exclude TCP_TIME_WAIT (1 << 6): TIME_WAIT sockets lose sk_uid (report uid 0).
	if proto == syscall.IPPROTO_TCP {
		req.states = 0xfff &^ (1 << 6)
	} else {
		req.states = 0xffffffff
	}
	binary.BigEndian.PutUint16(req.id.sport[:], srcPort)
	binary.BigEndian.PutUint16(req.id.dport[:], dstPort)
	copy(req.id.src[:], src)
	copy(req.id.dst[:], dst)
	req.id.cookie[0] = inetDiagNocoarse
	req.id.cookie[1] = inetDiagNocoarse

	reqBytes := (*[reqLen]byte)(unsafe.Pointer(&req))[:]
	copy(pkt[hdrLen:], reqBytes)

	if err := syscall.Sendto(fd, pkt[:], 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, false
	}

	var rbuf [512]byte
	n, _, err := syscall.Recvfrom(fd, rbuf[:], 0)
	if err != nil || n < hdrLen {
		return 0, false
	}

	msgs, err := syscall.ParseNetlinkMessage(rbuf[:n])
	if err != nil {
		return 0, false
	}
	const msgLen = int(unsafe.Sizeof(inetDiagMsg{}))
	for _, m := range msgs {
		if m.Header.Type == syscall.NLMSG_ERROR || m.Header.Type == syscall.NLMSG_DONE {
			return 0, false
		}
		if m.Header.Type == sockDiagByFamily && len(m.Data) >= msgLen {
			dm := (*inetDiagMsg)(unsafe.Pointer(&m.Data[0]))
			if proto == syscall.IPPROTO_TCP && dm.state == 6 { // TCP_TIME_WAIT
				continue
			}
			return int(dm.uid), true
		}
	}
	return 0, false
}
