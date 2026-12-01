package bruecke

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func bindDNSInterface(iface string) func(string, string, syscall.RawConn) error {
	return boundSocket(iface, 0)
}

func bindEgressSocket(iface string, mark uint32) func(string, string, syscall.RawConn) error {
	return boundSocket(iface, mark)
}

func boundSocket(iface string, mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, conn syscall.RawConn) error {
		var bindErr error
		if err := conn.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), iface)
			if bindErr == nil && mark != 0 {
				bindErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
		}); err != nil {
			return err
		}
		return bindErr
	}
}
