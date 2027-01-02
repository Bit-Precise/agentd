package agent

import (
	"net"
	"net/netip"
	"strings"
)

// isLoopbackAddr reports whether host:port (or bare host) targets localhost /
// loopback, in which case netns physical interface binding must be skipped so
// local services and proxies keep working (inspired by tailscale/net/netns).
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}
