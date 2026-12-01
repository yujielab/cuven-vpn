package hy2

import (
	"context"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cover"
)

// keeper replaces HY2's fixed QUIC keep-alive at obfuscation level 1 and 2
// with cover datagrams at random intervals that a standard Hysteria 2 server
// acknowledges and drops. All methods accept a nil receiver, which means
// level 0.
//
// Step 0 stub: unit 3 implements it; the method set is fixed.
type keeper struct {
	_ [0]func()
}

// newKeeper returns nil for cover.Off. conn returns the current connection,
// or nil while the session reconnects.
func newKeeper(level cover.Level, conn func() *quic.Conn) *keeper {
	_, _ = level, conn
	return nil
}

// ownsKeepalive reports whether quic-go's KeepAlivePeriod must be zero.
func (k *keeper) ownsKeepalive() bool { return false }

// run sends keeper datagrams until ctx ends.
func (k *keeper) run(ctx context.Context) { _ = ctx }

// coverBytesSent returns the keeper datagram bytes sent so far.
func (k *keeper) coverBytesSent() uint64 { return 0 }
