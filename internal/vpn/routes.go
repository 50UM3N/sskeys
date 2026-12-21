package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// RouteReport describes a point-in-time OS routing decision. BoxInterface is
// empty if the kernel did not identify a path. A tunnel is no proof of access.
type RouteReport struct {
	VPNs         []string
	BoxInterface string
	BoxVPN       bool
	Conflicts    []string
}

// Check guards a new connection against conflicts detected by InspectRoutes.
func (r RouteReport) Check() error {
	if len(r.Conflicts) != 0 {
		return errors.New(r.Conflicts[0])
	}
	return nil
}

type adapter struct {
	name      string
	vpn       bool
	addresses []netip.Prefix
	routes    []netip.Prefix
}

var errRoutes = errors.New("cannot verify local interfaces and routes, check network permissions and retry")

// InspectRoutes reads interfaces and routes without elevation or contacting
// Box. Pass an empty Config when there is no planned connection to compare.
func InspectRoutes(cfg Config, boxIP string) (RouteReport, error) {
	var box netip.Addr
	if boxIP != "" {
		ip, err := netip.ParseAddr(boxIP)
		if err != nil || ip.Zone() != "" {
			return RouteReport{}, errors.New("expected the Box IP address without a port")
		}
		box = ip.Unmap()
	}
	links, selected, err := systemRoutes(box)
	if err != nil {
		return RouteReport{}, errRoutes
	}
	return compareRoutes(cfg, links, selected, wireGuardIdentities(cfg.localKey))
}

// Only identify likely VPNs. Point-to-point flags or OS adapter descriptions
// also cover tunnels with custom names. A physical default route is normal.
var tunnelName = regexp.MustCompile(`(?i)^(sskeys$|(?:wg|tun|utun|tap|ppp|vpn|zt)(?:[0-9._ -]|$)|wireguard|tailscale|zerotier|openvpn|mullvad|nordlynx|protonvpn|cloudflarewarp|ipsec)`)

func displayName(name string) string {
	quoted := strconv.QuoteToASCII(name)
	return quoted[1 : len(quoted)-1]
}

// compareRoutes emits at most one actionable finding per interface.
func compareRoutes(cfg Config, links map[int]*adapter, selected int, publicKeys string) (RouteReport, error) {
	var report RouteReport
	wanted, err := profileRoutes(cfg)
	if err != nil {
		return report, err
	}
	wg := make(map[string]string)
	for line := range strings.SplitSeq(publicKeys, "\n") {
		line = strings.TrimRight(line, "\r ")
		if i := strings.LastIndexAny(line, "\t "); i > 0 {
			wg[strings.TrimRight(line[:i], " \t")] = line[i+1:]
		}
	}
	for index, link := range links {
		name := displayName(link.name)
		key, known := wg[link.name]
		isVPN := known || (link.vpn || tunnelName.MatchString(link.name)) && link.routed()
		if isVPN {
			report.VPNs = append(report.VPNs, name)
		}
		if selected == index {
			report.BoxInterface, report.BoxVPN = name, isVPN
		}
		if len(wanted) == 0 {
			continue
		}
		var conflict string
		switch {
		case strings.EqualFold(link.name, tunnel):
			conflict = "the sskeys interface name is already in use"
		case cfg.localKey != "" && key == cfg.localKey:
			conflict = name + " already uses this WireGuard identity"
		default:
			conflict = link.overlap(name, isVPN, wanted)
		}
		if conflict != "" {
			report.Conflicts = append(report.Conflicts, conflict)
		}
	}
	slices.Sort(report.VPNs)
	slices.Sort(report.Conflicts)
	return report, nil
}

type profileRoute struct {
	netip.Prefix
	full bool
}

// A WireGuard Address can install an on-link prefix outside AllowedIPs.
// Detect split defaults independently for each family. More specific
// requests still matter even when a profile also requests a default.
func profileRoutes(cfg Config) ([]profileRoute, error) {
	var result []profileRoute
	for n, value := range []string{cfg.Address, cfg.AllowedIPs} {
		if value == "" {
			continue
		}
		first := len(result)
		var v4, v6 []netip.Prefix
		present := make(map[netip.Prefix]bool)
		for item := range strings.SplitSeq(value, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(item))
			if err != nil {
				return nil, errors.New("invalid WireGuard network prefix")
			}
			p = p.Masked()
			if present[p] {
				continue
			}
			present[p] = true
			result = append(result, profileRoute{Prefix: p})
			if p.Addr().Is4() {
				v4 = append(v4, p)
			} else {
				v6 = append(v6, p)
			}
		}
		if n == 0 {
			continue
		}
		full4, full6 := coversDefault(v4), coversDefault(v6)
		for i := first; i < len(result); i++ {
			p := &result[i]
			p.full = p.Addr().Is4() && full4 || p.Addr().Is6() && full6
			for bits := p.Bits() - 1; p.full && bits >= 0; bits-- {
				if present[netip.PrefixFrom(p.Addr(), bits).Masked()] {
					p.full = false
				}
			}
		}
	}
	return result, nil
}

// Exclude link-local and multicast bookkeeping and loopback neighbors.
// Default routes and the zero half of a split default are meaningful.
func routable(p netip.Prefix) bool {
	ip := p.Addr()
	return ip.IsGlobalUnicast() || ip.IsUnspecified() && p.Bits() < ip.BitLen()
}

func (a *adapter) routed() bool {
	return slices.ContainsFunc(a.addresses, routable) || slices.ContainsFunc(a.routes, routable)
}

func (a *adapter) overlap(name string, vpn bool, wanted []profileRoute) string {
	for _, existing := range [][]netip.Prefix{a.addresses, a.routes} {
		for _, network := range existing {
			if !routable(network) || !vpn && network.Bits() == 0 {
				continue
			}
			for _, p := range wanted {
				if !vpn && p.full || !p.Overlaps(network) {
					continue
				}
				return fmt.Sprintf("%s uses %s, overlapping WireGuard %s", name, network.Masked(), p.Prefix)
			}
		}
	}
	return ""
}
