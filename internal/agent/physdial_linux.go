//go:build linux

package agent

import (
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"agentd/internal/elevator"
)

// LinuxBypassMark matches elevator's policy routing fwmark rule so marked
// sockets bypass the TUN routing table for both IPv4 and IPv6 without being
// tied to a static source IP (inspired by tailscale/net/netns).
const LinuxBypassMark = 0x5200

var (
	linuxMarkOnce sync.Once
	linuxMarkOK   bool
)

func probeLinuxMark() bool {
	linuxMarkOnce.Do(func() {
		addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:1")
		if err != nil {
			return
		}
		c, err := net.DialUDP("udp4", nil, addr)
		if err != nil {
			return
		}
		defer c.Close()
		rc, err := c.SyscallConn()
		if err != nil {
			return
		}
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, LinuxBypassMark)
		}); err == nil && serr == nil {
			linuxMarkOK = true
		}
	})
	return linuxMarkOK
}

// physicalDialer prefers SO_MARK (with SO_BINDTODEVICE fallback when permitted)
// and falls back to source-IP binding when running unprivileged without CAP_NET_ADMIN.
// Loopback destinations are never pinned to the physical interface.
func physicalDialer(p elevator.Physical) *net.Dialer {
	ifName := p.Interface
	return &net.Dialer{
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if isLoopbackAddr(address) {
				return nil
			}
			var serr error
			err := c.Control(func(fd uintptr) {
				if probeLinuxMark() {
					serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, LinuxBypassMark)
					return
				}
				if ifName != "" {
					// Best-effort SO_BINDTODEVICE; ignore EPERM when unprivileged
					// because physicalLocal still routes via the source-IP policy rule.
					_ = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifName)
				}
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
}

func physicalNetwork(network string, p elevator.Physical) string {
	if probeLinuxMark() || p.IPv4 == "" {
		return network
	}
	switch network {
	case "tcp":
		return "tcp4"
	case "udp":
		return "udp4"
	}
	return network
}

func physicalLocal(network string, p elevator.Physical) net.Addr {
	if probeLinuxMark() {
		return nil
	}
	ip := net.ParseIP(p.IPv4)
	if ip == nil {
		return nil
	}
	if network == "udp" || network == "udp4" {
		return &net.UDPAddr{IP: ip}
	}
	return &net.TCPAddr{IP: ip}
}
