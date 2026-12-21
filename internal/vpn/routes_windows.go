package vpn

import (
	"net/netip"
	"regexp"
	"unsafe"

	"golang.org/x/sys/windows"
)

var vpnDriver = regexp.MustCompile(`(?i)(wireguard|wintun|openvpn|tap-windows|tailscale|zerotier|anyconnect|globalprotect|fortinet.*vpn|cloudflare warp|nordlynx|protonvpn|mullvad|vpn adapter)`)

// systemRoutes uses IP Helper for both route families. GetBestInterfaceEx
// applies the OS metrics to the requested address without opening a socket.
func systemRoutes(box netip.Addr) (map[int]*adapter, int, error) {
	links, err := windowsAdapters()
	if err != nil {
		return nil, 0, err
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil || table == nil {
		return nil, 0, errRoutes
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, row := range table.Rows() {
		link := links[int(row.InterfaceIndex)]
		if link == nil || row.Loopback != 0 || row.ValidLifetime == 0 {
			continue
		}
		dest := &row.DestinationPrefix
		var ip netip.Addr
		switch dest.Prefix.Family {
		case windows.AF_INET:
			ip = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&dest.Prefix)).Addr)
		case windows.AF_INET6:
			ip = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&dest.Prefix)).Addr)
		default:
			continue
		}
		prefix := netip.PrefixFrom(ip, int(dest.PrefixLength))
		if !prefix.IsValid() {
			return nil, 0, errRoutes
		}
		link.routes = append(link.routes, prefix)
	}
	var selected uint32
	if box.IsValid() {
		var sa windows.Sockaddr = &windows.SockaddrInet6{Addr: box.As16()}
		if box.Is4() {
			sa = &windows.SockaddrInet4{Addr: box.As4()}
		}
		if windows.GetBestInterfaceEx(sa, &selected) != nil {
			selected = 0
		}
	}
	return links, int(selected), nil
}

func windowsAdapters() (map[int]*adapter, error) {
	size := uint32(15 << 10)
	for size > 0 && size <= 4<<20 {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		const flags = windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_SKIP_DNS_SERVER
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size > uint32(len(buf)) {
			continue
		}
		if err != nil {
			return nil, err
		}
		links := make(map[int]*adapter)
		for p := head; p != nil; p = p.Next {
			if p.OperStatus != windows.IfOperStatusUp || p.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			index := p.IfIndex
			if index == 0 {
				index = p.Ipv6IfIndex
			}
			if index == 0 || p.FriendlyName == nil {
				return nil, errRoutes
			}
			link := &adapter{name: windows.UTF16PtrToString(p.FriendlyName)}
			link.vpn = p.IfType == windows.IF_TYPE_TUNNEL || p.IfType == windows.IF_TYPE_PPP ||
				p.Description != nil && vpnDriver.MatchString(windows.UTF16PtrToString(p.Description))
			for addr := p.FirstUnicastAddress; addr != nil; addr = addr.Next {
				ip, ok := netip.AddrFromSlice(addr.Address.IP())
				if !ok {
					return nil, errRoutes
				}
				prefix := netip.PrefixFrom(ip, int(addr.OnLinkPrefixLength))
				if !prefix.IsValid() {
					return nil, errRoutes
				}
				link.addresses = append(link.addresses, prefix)
			}
			links[int(index)] = link
		}
		return links, nil
	}
	return nil, errRoutes
}
