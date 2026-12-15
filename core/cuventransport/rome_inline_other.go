//go:build !unix

package cuventransport

import "syscall"

const romeTryWriteOK = false

func romeTryWrite(syscall.RawConn, []byte) (int, error) { return 0, syscall.EINVAL }
