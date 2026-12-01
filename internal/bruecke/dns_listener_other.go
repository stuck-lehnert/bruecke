//go:build !linux

package bruecke

import (
	"fmt"
	"syscall"
)

func bindDNSInterface(iface string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("binding DNS sockets to WireGuard interface %s requires Linux", iface)
	}
}

func bindEgressSocket(iface string, _ uint32) func(string, string, syscall.RawConn) error {
	return bindDNSInterface(iface)
}
