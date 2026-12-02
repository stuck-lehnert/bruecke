package bruecke

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type egressConfig struct {
	addresses []netip.Prefix
	mtu       uint64
	default4  bool
	default6  bool
	wireguard string
}

func validateOutboundVPN(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > 16*1024 {
		return fmt.Errorf("outbound WireGuard configuration exceeds 16 KiB")
	}
	_, err := parseEgressConfig(raw)
	return err
}

// Only parse a data subset of wg-quick configs. In particular, never pass user
// input to wg-quick, which executes hooks and modifies the host's default routes.
func parseEgressConfig(raw string) (egressConfig, error) {
	var config egressConfig
	var allowedIPs []netip.Prefix
	var section string
	var native strings.Builder
	seen := make(map[string]bool)

	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		invalid := func() (egressConfig, error) {
			return egressConfig{}, fmt.Errorf("invalid or unsupported WireGuard setting on line %d", i+1)
		}

		if (line == "[Interface]" && section == "") || (line == "[Peer]" && section == "[Interface]") {
			section = line
			fmt.Fprintln(&native, section)
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		field := section + key
		if !ok || value == "" || seen[field] {
			return invalid()
		}
		seen[field] = true

		switch field {
		case "[Interface]Address", "[Peer]AllowedIPs":
			for _, item := range strings.Split(value, ",") {
				prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
				if err != nil || prefix.Addr().Is4In6() {
					return invalid()
				}
				if key == "Address" {
					if prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
						return invalid()
					}
					config.addresses = append(config.addresses, prefix)
				} else {
					allowedIPs = append(allowedIPs, prefix.Masked())
				}
			}
			continue
		case "[Interface]DNS", "[Interface]Table":
			// Brücke manages DNS and policy routing independently of wg-quick.
			continue
		case "[Interface]MTU":
			mtu, err := strconv.ParseUint(value, 10, 16)
			if err != nil || mtu < 1280 || mtu > 65535 {
				return invalid()
			}
			config.mtu = mtu
			continue
		case "[Interface]PrivateKey", "[Peer]PublicKey", "[Peer]PresharedKey":
			decoded, err := base64.StdEncoding.Strict().DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return invalid()
			}
		case "[Peer]Endpoint":
			host, port, err := net.SplitHostPort(value)
			number, portErr := strconv.ParseUint(port, 10, 16)
			if err != nil || portErr != nil || host == "" || number == 0 || strings.ContainsAny(host, " \t\r\n") {
				return invalid()
			}
		case "[Peer]PersistentKeepalive":
			if _, err := strconv.ParseUint(value, 10, 16); err != nil && value != "off" {
				return invalid()
			}
		default:
			return invalid()
		}
		fmt.Fprintf(&native, "%s = %s\n", key, value)
	}

	if !seen["[Interface]PrivateKey"] || !seen["[Peer]PublicKey"] || !seen["[Peer]Endpoint"] {
		return egressConfig{}, fmt.Errorf("outbound WireGuard requires private and peer public keys and an endpoint")
	}

	var address4, address6 bool
	for _, address := range config.addresses {
		address4 = address4 || address.Addr().Is4()
		address6 = address6 || address.Addr().Is6()
	}

	// An endpoint can carry either IP family, but Brücke needs a local tunnel
	// address for masquerading. Without a usable default the policy table
	// keeps only its blackhole route for that family.
	var usableAllowedIPs []string
	for _, prefix := range allowedIPs {
		ipv4 := prefix.Addr().Is4()
		if (ipv4 && !address4) || (!ipv4 && !address6) {
			continue
		}

		usableAllowedIPs = append(usableAllowedIPs, prefix.String())
		if prefix.Bits() == 0 {
			config.default4 = config.default4 || ipv4
			config.default6 = config.default6 || !ipv4
		}
	}

	if !config.default4 && !config.default6 {
		return egressConfig{}, fmt.Errorf("outbound WireGuard requires at least one default AllowedIPs route (0.0.0.0/0 or ::/0) with a matching [Interface] Address")
	}

	fmt.Fprintf(&native, "AllowedIPs = %s\n", strings.Join(usableAllowedIPs, ", "))
	config.wireguard = native.String()
	return config, nil
}
