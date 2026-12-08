//go:build !linux

package netpath

import "net"

// LabCongestionControl and ApplyLabCongestion are Linux lab switches (labcc_linux.go); elsewhere they do nothing.
func LabCongestionControl(string) {}

func ApplyLabCongestion(*net.TCPConn) {}
