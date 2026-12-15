//go:build !linux && !darwin

package romeclient

import "syscall"

func setNotSentLowat(syscall.RawConn, int) {}
