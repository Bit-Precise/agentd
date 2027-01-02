//go:build linux

package netmon

import (
	"sync"

	"golang.org/x/sys/unix"
)

type linuxWatcher struct {
	fd   int
	buf  [4096]byte
	once sync.Once
}

func newOSWatcher() (osWatcher, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &linuxWatcher{fd: fd}, nil
}

func (w *linuxWatcher) Wait() error {
	_, _, err := unix.Recvfrom(w.fd, w.buf[:], 0)
	return err
}

func (w *linuxWatcher) Close() error {
	var err error
	w.once.Do(func() { err = unix.Close(w.fd) })
	return err
}
