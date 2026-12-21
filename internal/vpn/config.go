// Package vpn manages a single WireGuard client tunnel named sskeys.
package vpn

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Config.Text contains the private key. Only the routing fields are for display.
type Config struct {
	Text, Endpoint, Address, AllowedIPs, DNS string
	FullTunnel                               bool
	localKey, peerKey                        string
}

const maxSize = 64 << 10

var (
	interfaceFields = []string{"PrivateKey", "Address", "DNS", "ListenPort", "MTU"}
	peerFields      = []string{"PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"}
	hostLabel       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Parse re-serializes a limited client profile. No comments, script hooks,
// arbitrary directives or raw input lines reach the privileged tool.
func Parse(raw string) (Config, error) {
	if len(raw) > maxSize {
		return Config{}, errors.New("WireGuard profile exceeds 64 KiB")
	}
	values := make(map[string]string)
	var fields []string
	var inPeer bool
	for i, line := range strings.Split(strings.TrimPrefix(raw, "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.EqualFold(line, "[Interface]") && fields == nil:
			fields = interfaceFields
			continue
		case strings.EqualFold(line, "[Peer]") && fields != nil && !inPeer:
			inPeer = true
			fields = peerFields
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		key := ""
		for _, field := range fields {
			if strings.EqualFold(name, field) {
				key = field
				break
			}
		}
		if !ok || key == "" || value == "" {
			return Config{}, fmt.Errorf("unsupported WireGuard line %d (one interface, one peer, no scripts)", i+1)
		}
		if old := values[key]; old != "" {
			switch key {
			case "Address", "DNS", "AllowedIPs":
				value = old + ", " + value
			default:
				return Config{}, fmt.Errorf("duplicate %s on line %d", key, i+1)
			}
		}
		values[key] = value
	}
	for _, key := range []string{"PrivateKey", "Address", "PublicKey", "AllowedIPs", "Endpoint"} {
		if values[key] == "" {
			return Config{}, fmt.Errorf("missing WireGuard %s", key)
		}
	}
	if values["PersistentKeepalive"] == "" {
		values["PersistentKeepalive"] = "25"
	}
	var cfg Config
	var text strings.Builder
	for _, section := range []struct {
		name string
		keys []string
	}{{"[Interface]\n", interfaceFields}, {"\n[Peer]\n", peerFields}} {
		text.WriteString(section.name)
		for _, key := range section.keys {
			if value := values[key]; value != "" {
				clean, err := cfg.validate(key, value)
				if err != nil {
					return Config{}, fmt.Errorf("invalid WireGuard %s: %w", key, err)
				}
				fmt.Fprintf(&text, "%s = %s\n", key, clean)
			}
		}
	}
	if text.Len() > maxSize {
		return Config{}, errors.New("normalized WireGuard profile exceeds 64 KiB")
	}
	cfg.Text = text.String()
	return cfg, nil
}

// validate never includes input values in errors. A typo could put a secret
// in any field.
func (cfg *Config) validate(key, value string) (string, error) {
	switch key {
	case "PrivateKey", "PublicKey", "PresharedKey":
		raw, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(raw) != 32 || [32]byte(raw) == [32]byte{} {
			return "", errors.New("expected a base64-encoded 32-byte key")
		}
		value = base64.StdEncoding.EncodeToString(raw)
		if key == "PrivateKey" {
			private, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return "", errors.New("invalid private key")
			}
			cfg.localKey = base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
		} else if key == "PublicKey" {
			cfg.peerKey = value
		}
	case "Endpoint":
		host, port, err := net.SplitHostPort(value)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || number == 0 || !validHost(host) {
			return "", errors.New("expected host:port or [IPv6]:port")
		}
		value = net.JoinHostPort(host, strconv.FormatUint(number, 10))
		cfg.Endpoint = value
	case "Address", "DNS", "AllowedIPs":
		items := strings.Split(value, ",")
		var routes []netip.Prefix
		for i, item := range items {
			item = strings.TrimSpace(item)
			ip, err := netip.ParseAddr(item)
			if key == "DNS" {
				if err != nil || ip.Zone() != "" {
					return "", errors.New("expected DNS server IP addresses")
				}
				items[i] = ip.String()
				continue
			}
			prefix, prefixErr := netip.ParsePrefix(item)
			if err == nil && ip.Zone() == "" {
				prefix = netip.PrefixFrom(ip, ip.BitLen())
			} else if prefixErr != nil {
				return "", errors.New("expected an IP address or CIDR")
			}
			if key == "AllowedIPs" {
				prefix = prefix.Masked()
				routes = append(routes, prefix)
			}
			items[i] = prefix.String()
		}
		value = strings.Join(items, ", ")
		if key == "AllowedIPs" {
			cfg.AllowedIPs = value
			cfg.FullTunnel = coversDefault(routes)
		} else if key == "Address" {
			cfg.Address = value
		} else if key == "DNS" {
			cfg.DNS = value
		}
	case "ListenPort", "MTU", "PersistentKeepalive":
		if key == "PersistentKeepalive" && strings.EqualFold(value, "off") {
			value = "0"
		}
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil || key == "MTU" && n < 576 {
			return "", errors.New("expected a valid unsigned 16-bit number")
		}
		value = strconv.FormatUint(n, 10)
	default:
		return "", errors.New("unsupported directive")
	}
	return value, nil
}

// coversDefault also detects a default route split into several smaller CIDRs.
// Each pair of distinct complete child prefixes covers their parent.
func coversDefault(routes []netip.Prefix) bool {
	full := make(map[netip.Prefix]bool)
	half := make(map[netip.Prefix]bool)
	for _, p := range routes {
		for !full[p] {
			full[p] = true
			if p.Bits() == 0 {
				return true
			}
			p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			if !half[p] {
				half[p] = true
				break
			}
		}
	}
	return false
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}
