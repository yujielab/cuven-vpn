//go:build !darwin && !linux

package netpath

import "syscall"

const canBindInterface = false

func bindToInterface(syscall.RawConn, bool, int) error { return nil }

func setNotSentLowat(syscall.RawConn, int) {}
