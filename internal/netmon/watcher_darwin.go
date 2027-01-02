//go:build darwin

package netmon

import (
	"sync"

	"golang.org/x/sys/unix"
)

type darwinWatcher struct {
	fd   int
	buf  [2048]byte
	once sync.Once
}

func newOSWatcher() (osWatcher, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	return &darwinWatcher{fd: fd}, nil
}

func (w *darwinWatcher) Wait() error {
	_, err := unix.Read(w.fd, w.buf[:])
	return err
}

func (w *darwinWatcher) Close() error {
	var err error
	w.once.Do(func() { err = unix.Close(w.fd) })
	return err
}
