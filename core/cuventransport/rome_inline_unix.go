//go:build unix

package cuventransport

import "syscall"

const romeTryWriteOK = true

// romeTryWrite writes p to the socket without waiting: n < len(p) when its send buffer is full.
func romeTryWrite(raw syscall.RawConn, p []byte) (n int, werr error) {
	err := raw.Write(func(fd uintptr) bool {
		for n < len(p) {
			m, e := syscall.Write(int(fd), p[n:])
			if e == syscall.EINTR {
				continue
			}
			if e == syscall.EAGAIN {
				break
			}
			if e != nil {
				werr = e
				break
			}
			n += m
		}
		return true
	})
	if err != nil {
		return n, err
	}
	return n, werr
}
