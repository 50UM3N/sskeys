package vpn

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// Ask the kernel for all routing tables. A WireGuard default often lives
// in a separate policy table and would be invisible in the main table.
func readRoutes(links map[int]*adapter) error {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_UNSPEC)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return errRoutes
		}
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		var header unix.RtMsg
		if _, err := binary.Decode(m.Data, binary.NativeEndian, &header); err != nil {
			return errRoutes
		}
		if header.Type != syscall.RTN_UNICAST || header.Flags&unix.RTM_F_CLONED != 0 {
			continue
		}
		var dest netip.Addr
		switch header.Family {
		case syscall.AF_INET:
			dest = netip.IPv4Unspecified()
		case syscall.AF_INET6:
			dest = netip.IPv6Unspecified()
		default:
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return err
		}
		var indices []int
		for _, attr := range attrs {
			b := attr.Value
			switch attr.Attr.Type {
			case syscall.RTA_DST:
				if len(b)*8 != dest.BitLen() {
					return errRoutes
				}
				dest, _ = netip.AddrFromSlice(b)
			case syscall.RTA_OIF:
				if len(b) != 4 {
					return errRoutes
				}
				indices = append(indices, int(binary.NativeEndian.Uint32(b)))
			case syscall.RTA_MULTIPATH:
				for len(b) > 0 {
					var next unix.RtNexthop
					if _, err := binary.Decode(b, binary.NativeEndian, &next); err != nil {
						return errRoutes
					}
					length := (int(next.Len) + 3) &^ 3
					if length < unix.SizeofRtNexthop || length > len(b) {
						return errRoutes
					}
					if next.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) == 0 {
						indices = append(indices, int(next.Ifindex))
					}
					b = b[length:]
				}
			}
		}
		p := netip.PrefixFrom(dest, int(header.Dst_len))
		if !p.IsValid() {
			return errRoutes
		}
		for _, index := range indices {
			if link := links[index]; link != nil {
				link.routes = append(link.routes, p)
			}
		}
	}
	return nil
}

// ip route get evaluates policy rules for this user without sending traffic.
func routeTo(box netip.Addr) string {
	ip, err := wireGuardTool("ip")
	if err != nil {
		return ""
	}
	out := readStatus(ip, "-j", "route", "get", box.String())
	var rows []struct{ Dev string }
	if json.Unmarshal([]byte(out), &rows) == nil && len(rows) == 1 {
		return rows[0].Dev
	}
	return ""
}
