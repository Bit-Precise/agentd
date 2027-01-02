package elevator

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"agentd/internal/atomicfile"
)

const darwinResolverHeader = "# agentd split DNS resolver; managed by agentd elevator\n"

// writeDarwinSplitResolvers configures macOS Split DNS via /etc/resolver/<domain>
// files (inspired by tailscale/net/dns/manager_darwin.go), avoiding global DNS
// hijacking when only specific workspace/routed suffixes need the built-in DNS.
func writeDarwinSplitResolvers(dir string, domains []string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	content := []byte(darwinResolverHeader + "nameserver 198.18.0.2\n")
	var written []string
	seen := map[string]bool{}
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || seen[d] || strings.ContainsAny(d, "/:\\ \t\r\n") || d == "." || d == ".." {
			continue
		}
		seen[d] = true
		p := filepath.Join(dir, d)
		if err := atomicfile.WriteFile(p, content, 0o644); err != nil {
			removeDarwinSplitResolvers(written)
			return nil, err
		}
		written = append(written, p)
	}
	return written, nil
}

func removeDarwinSplitResolvers(paths []string) {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err == nil && strings.HasPrefix(string(b), darwinResolverHeader) {
			_ = os.Remove(p)
		}
	}
}

// darwinPhysical finds the default route that is not ours.
func darwinPhysical(skip string) (Physical, error) {
	out, err := run("netstat", "-rn", "-f", "inet")
	if err != nil {
		return Physical{}, err
	}
	var p Physical
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" {
			continue
		}
		netif := f[3]
		if netif == skip || strings.HasPrefix(netif, "utun") && skip == "" {
			continue
		}
		p.Interface, p.Gateway = netif, f[1]
		break
	}
	if p.Interface == "" {
		return p, errors.New("no IPv4 default route")
	}
	if net.ParseIP(p.Gateway) == nil {
		p.Gateway = ""
	}
	ifi, err := net.InterfaceByName(p.Interface)
	if err != nil {
		return p, err
	}
	p.Index = ifi.Index
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLinkLocalUnicast() {
			continue
		}
		if ipn.IP.To4() != nil && p.IPv4 == "" {
			p.IPv4 = ipn.IP.String()
		} else if ipn.IP.To4() == nil && p.IPv6 == "" {
			p.IPv6 = ipn.IP.String()
		}
	}
	return p, nil
}

func scutilShow(key string) string {
	out, _ := runIn("open\nshow "+key+"\nquit\n", "scutil")
	return out
}

func scutilScalar(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " : "); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func scutilArray(out, key string) []string {
	var vals []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, key+" : <array>") {
			in = true
			continue
		}
		if in {
			if t == "}" {
				break
			}
			if _, v, ok := strings.Cut(t, " : "); ok {
				vals = append(vals, strings.TrimSpace(v))
			}
		}
	}
	return vals
}

// dnsDict is the part of a DNS dictionary we save and restore.
type dnsDict struct {
	exists  bool
	servers []string
	search  []string
	domain  string
}

func readDict(key string) dnsDict {
	out := scutilShow(key)
	if !strings.Contains(out, "<dictionary>") {
		return dnsDict{}
	}
	return dnsDict{exists: true, servers: scutilArray(out, "ServerAddresses"), search: scutilArray(out, "SearchDomains"), domain: scutilScalar(out, "DomainName")}
}

func writeDict(key string, d dnsDict) error {
	if !d.exists {
		_, err := runIn("open\nremove "+key+"\nquit\n", "scutil")
		return err
	}
	script := "open\nd.init\n"
	if len(d.servers) > 0 {
		script += "d.add ServerAddresses * " + strings.Join(d.servers, " ") + "\n"
	}
	if len(d.search) > 0 {
		script += "d.add SearchDomains * " + strings.Join(d.search, " ") + "\n"
	}
	if d.domain != "" {
		script += "d.add DomainName " + d.domain + "\n"
	}
	script += "set " + key + "\nquit\n"
	_, err := runIn(script, "scutil")
	return err
}

// darwinDNS is the primary service's DNS as found before the takeover.
// The takeover writes a Setup: (manual) DNS dictionary for the service in
// the dynamic store: unlike the DHCP-managed State: key, a manual resolver
// is not scoped to the physical interface, so the system's queries follow
// the routing table into the TUN. The override never touches the saved
// preferences, so a reboot or a preferences apply resets it even if the
// elevator dies; restore writes back the old dictionary or removes ours.
type darwinDNS struct {
	service string
	state   dnsDict
	setup   dnsDict
}

func (d darwinDNS) upstream() []string {
	if d.setup.exists && len(d.setup.servers) > 0 {
		return d.setup.servers
	}
	return d.state.servers
}

func readDNS() (darwinDNS, error) {
	svc := scutilScalar(scutilShow("State:/Network/Global/IPv4"), "PrimaryService")
	if svc == "" {
		return darwinDNS{}, errors.New("no primary network service")
	}
	return darwinDNS{service: svc, state: readDict("State:/Network/Service/" + svc + "/DNS"), setup: readDict("Setup:/Network/Service/" + svc + "/DNS")}, nil
}

func flushDNS() {
	_, _ = run("dscacheutil", "-flushcache")
	_, _ = run("killall", "-HUP", "mDNSResponder")
}

// takeOverDNS points the primary service at the built-in DNS.
func takeOverDNS(d darwinDNS) error {
	su := d.setup
	if !su.exists {
		su = dnsDict{exists: true, search: d.state.search, domain: d.state.domain}
	}
	su.servers = []string{"198.18.0.2"}
	err := writeDict("Setup:/Network/Service/"+d.service+"/DNS", su)
	flushDNS()
	return err
}

// restoreDNS writes back what readDNS found.
func restoreDNS(d darwinDNS) {
	_ = writeDict("Setup:/Network/Service/"+d.service+"/DNS", d.setup)
	flushDNS()
}

func setup(mtu int, overrideDNS, fakeOnly bool, splitDomains []string, log *slog.Logger) (*session, error) {
	phys, err := darwinPhysical("")
	if err != nil {
		return nil, err
	}
	saved, err := readDNS()
	if err != nil {
		return nil, err
	}
	upstream := saved.upstream()
	if len(upstream) == 0 && phys.Gateway != "" {
		upstream = []string{phys.Gateway}
	}
	dev, err := wgtun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, err
	}
	fd, err := unix.Dup(int(dev.File().Fd()))
	dev.Close() // the duplicate keeps the interface alive
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var undo []func()
	cleanup := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	if _, err := run("ifconfig", name, "inet", "198.18.0.1", "198.18.0.1", "netmask", "255.254.0.0", "mtu", fmt.Sprint(mtu), "up"); err != nil {
		f.Close()
		return nil, err
	}
	_, _ = run("ifconfig", name, "inet6", "2001:2::1", "prefixlen", "48")
	routes4 := []string{"198.18.0.0/15", "0.0.0.0/1", "128.0.0.0/1"}
	if fakeOnly {
		routes4 = routes4[:1]
	}
	for _, r := range routes4 {
		if _, err := run("route", "-q", "-n", "add", "-inet", r, "-interface", name); err != nil {
			cleanup()
			f.Close()
			return nil, err
		}
		r := r
		undo = append(undo, func() { _, _ = run("route", "-q", "-n", "delete", "-inet", r, "-interface", name) })
	}
	_, _ = run("route", "-q", "-n", "add", "-inet6", "2001:2::/48", "-interface", name)
	if phys.IPv6 != "" && !fakeOnly {
		for _, r := range []string{"::/1", "8000::/1"} {
			if _, err := run("route", "-q", "-n", "add", "-inet6", r, "-interface", name); err == nil {
				r := r
				undo = append(undo, func() { _, _ = run("route", "-q", "-n", "delete", "-inet6", r, "-interface", name) })
			}
		}
	}
	dnsState := saved
	useSplit := overrideDNS && len(splitDomains) > 0
	if useSplit {
		written, serr := writeDarwinSplitResolvers("/etc/resolver", splitDomains)
		if serr != nil {
			log.Warn("write macOS split DNS resolvers; falling back to global DNS", "err", serr)
			useSplit = false
		} else {
			flushDNS()
			log.Info("macOS split DNS configured", "domains", splitDomains)
			undo = append(undo, func() {
				removeDarwinSplitResolvers(written)
				flushDNS()
			})
		}
	}
	if overrideDNS && !useSplit {
		if err := takeOverDNS(saved); err != nil {
			log.Warn("override system DNS", "err", err)
		}
		undo = append(undo, func() { restoreDNS(dnsState) })
	}
	cur := phys
	return &session{file: f, name: name, physical: phys, dns: upstream, cleanup: cleanup,
		refresh: func() (Physical, []string, bool) {
			p, err := darwinPhysical(name)
			if err != nil || p == cur {
				return cur, upstream, false
			}
			// A new primary service: give the old one its DNS back and take over the new one.
			if d, err := readDNS(); err == nil && d.service != dnsState.service {
				if overrideDNS && !useSplit {
					restoreDNS(dnsState)
				}
				dnsState = d
				if up := d.upstream(); len(up) > 0 && up[0] != "198.18.0.2" {
					upstream = up
				}
				if overrideDNS && !useSplit {
					_ = takeOverDNS(d)
				}
			}
			cur = p
			return p, upstream, true
		}}, nil
}
