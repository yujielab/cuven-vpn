package netpath

import "net"

// SetNotSentLowat sets TCP_NOTSENT_LOWAT on an open carrier connection, best effort (a striped TCP carrier keeps
// less unsent data in each of its connections than a single carrier does: wg/tcp_stripe.go).
func SetNotSentLowat(conn *net.TCPConn, bytes int) {
	if conn == nil || bytes <= 0 {
		return
	}
	if raw, err := conn.SyscallConn(); err == nil {
		setNotSentLowat(raw, bytes)
	}
}
