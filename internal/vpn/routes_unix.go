//go:build linux || darwin

package vpn

import (
	"net"
	"net/netip"
)

func systemRoutes(box netip.Addr) (map[int]*adapter, int, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, 0, err
	}
	links := make(map[int]*adapter)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, 0, err
		}
		link := &adapter{name: iface.Name, vpn: iface.Flags&net.FlagPointToPoint != 0}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil {
				return nil, 0, err
			}
			link.addresses = append(link.addresses, p)
		}
		links[iface.Index] = link
	}
	if err := readRoutes(links); err != nil {
		return nil, 0, err
	}
	if box.IsValid() {
		name := routeTo(box)
		for index, link := range links {
			if link.name == name {
				return links, index, nil
			}
		}
	}
	return links, 0, nil
}
