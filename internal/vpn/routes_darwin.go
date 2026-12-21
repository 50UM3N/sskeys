package vpn

import (
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// Skip ARP/NDP cache entries and scoped defaults. macOS can leave several
// utun interfaces up with only link-local IPv6 and an interface-scoped ::/0.
func readRoutes(links map[int]*adapter) error {
	data, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseRoutingMessage(data)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		m, ok := msg.(*syscall.RouteMessage)
		if !ok {
			continue
		}
		flags := m.Header.Flags
		link := links[int(m.Header.Index)]
		if link == nil || flags&syscall.RTF_UP == 0 ||
			flags&(syscall.RTF_REJECT|syscall.RTF_BLACKHOLE|syscall.RTF_LLINFO|syscall.RTF_WASCLONED|syscall.RTF_LOCAL) != 0 {
			continue
		}
		p, err := darwinPrefix(m)
		if err != nil {
			return err
		}
		if !p.IsValid() || p.Bits() == 0 && flags&syscall.RTF_IFSCOPE != 0 {
			continue
		}
		link.routes = append(link.routes, p)
	}
	return nil
}

// Darwin's routing socket aligns each sockaddr to four bytes. A compact
// netmask can omit its family and all trailing zero bytes, including the
// entire address for a default route.
func darwinPrefix(m *syscall.RouteMessage) (netip.Prefix, error) {
	var fields [syscall.RTAX_NETMASK + 1][]byte
	b := m.Data
	for i := range fields {
		if m.Header.Addrs&(1<<i) == 0 {
			continue
		}
		if len(b) < 4 {
			return netip.Prefix{}, errRoutes
		}
		size := int(b[0])
		step := max(4, (size+3)&^3)
		if step > len(b) {
			return netip.Prefix{}, errRoutes
		}
		fields[i] = b[:size]
		b = b[step:]
	}
	dst := fields[syscall.RTAX_DST]
	if len(dst) < 2 {
		return netip.Prefix{}, errRoutes
	}
	var offset, length int
	switch dst[1] {
	case syscall.AF_INET:
		offset, length = 4, 4
	case syscall.AF_INET6:
		offset, length = 8, 16
	default:
		return netip.Prefix{}, nil
	}
	if len(dst) < offset+length {
		return netip.Prefix{}, errRoutes
	}
	ip, _ := netip.AddrFromSlice(dst[offset : offset+length])
	bits := ip.BitLen()
	if m.Header.Flags&syscall.RTF_HOST == 0 {
		mask := make(net.IPMask, length)
		if raw := fields[syscall.RTAX_NETMASK]; len(raw) > offset {
			copy(mask, raw[offset:])
		}
		ones, total := mask.Size()
		if total == 0 || ones == 0 && !ip.IsUnspecified() {
			return netip.Prefix{}, errRoutes
		}
		bits = ones
	}
	return netip.PrefixFrom(ip, bits), nil
}

func routeTo(box netip.Addr) string {
	family := "-inet"
	if box.Is6() {
		family = "-inet6"
	}
	output := readStatus("/sbin/route", "-n", "get", family, box.String())
	for line := range strings.SplitSeq(output, "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
			return strings.TrimSpace(name)
		}
	}
	return ""
}
