//go:build linux

package wg

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// readTCPInfo reads the kernel's TCP_INFO counters of conn.
func readTCPInfo(conn *net.TCPConn) (tcpInfo, bool) {
	if conn == nil {
		return tcpInfo{}, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return tcpInfo{}, false
	}
	var info *unix.TCPInfo
	controlErr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if controlErr != nil || err != nil || info == nil {
		return tcpInfo{}, false
	}
	return tcpInfo{
		srtt:          time.Duration(info.Rtt) * time.Microsecond,
		rttvar:        time.Duration(info.Rttvar) * time.Microsecond,
		segmentsIn:    uint64(info.Segs_in),
		segmentsOut:   uint64(info.Segs_out),
		retransmits:   uint64(info.Total_retrans),
		bytesSent:     info.Bytes_acked,
		bytesReceived: info.Bytes_received,
		outOfOrder:    uint64(info.Rcv_ooopack),
	}, true
}
