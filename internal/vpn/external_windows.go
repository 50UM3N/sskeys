package vpn

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ExternalUp reports an active WireGuard adapter without opening or
// managing a Windows tunnel service. Its routes still need an HTTPS probe.
func ExternalUp() bool {
	size := uint32(15 << 10)
	for size > 0 && size <= 4<<20 {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_DNS_SERVER, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return false
		}
		for p := head; p != nil; p = p.Next {
			if p.OperStatus == windows.IfOperStatusUp && p.Description != nil &&
				strings.HasPrefix(windows.UTF16PtrToString(p.Description), "WireGuard Tunnel") {
				return true
			}
		}
		break
	}
	return false
}
