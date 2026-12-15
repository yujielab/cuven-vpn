package romeclient

import (
	"errors"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The uplink's sender on carrier Q. Without a switch it is the fork's BBRv1 (quic.Config.CongestionControlBBR),
// which the spec does not name: ROME-v1 sends with bbrq both ways. The experiment up-cc (core/rome/exp, R18) gives
// the uplink the sender the relay's -rome-quic-cc gives the downlink, made by the same romecc.New with the same
// switches (cc-rttconfirm, cc-drain, cc-lt-*): up-cc alone is bbrq, up-cc=NAME is bbrq, bbr1, newreno or losstol.
// An unknown name leaves BBRv1, so an old build ignores a newer list.

// upCCName returns the sender up-cc names, or "" when the uplink keeps BBRv1.
func upCCName() string {
	v, ok := exp.Value("up-cc")
	if !ok {
		return ""
	}
	if v == "" {
		return romecc.BBRQ
	}
	if !romecc.Valid(v) {
		return ""
	}
	return v
}

// upCCRetry is how long installUpCC waits between attempts while the handshake is not yet confirmed (the client's
// is confirmed by the server's HANDSHAKE_DONE, up to an RTT after the handshake completes), and upCCGiveUp when it
// stops trying.
var (
	upCCRetry  = 5 * time.Millisecond
	upCCGiveUp = 10 * time.Second
)

// setUpCC installs the uplink's first sender (quic-go patch 19); tests replace it.
var setUpCC = func(c *quic.Conn, ctrl congestion.Controller) error { return c.SetInitialCongestionControl(ctrl) }

// installUpCC gives conn the sender up-cc names, once its handshake is confirmed, from a goroutine of its own. It
// does nothing without up-cc. A connection that closes first, or a controller that fails its start, keeps BBRv1.
// The channel closes once the sender is settled (at once without up-cc): cc-resume arms after it, since an install
// restarts the controller and would drop an armed resume (quic-go patch 19).
func installUpCC(conn *quic.Conn) <-chan struct{} {
	settled := make(chan struct{})
	name := upCCName()
	if name == "" {
		close(settled)
		return settled
	}
	ctrl := romecc.New(name) // made now: the switches are read when the session starts (package exp)
	go func() {
		defer close(settled)
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			return
		}
		deadline := time.Now().Add(upCCGiveUp)
		wait := upCCRetry
		for {
			err := setUpCC(conn, ctrl)
			if err == nil {
				cuventransport.RomeNoteSender(conn, ctrl) // udpfec's gate reads its floor (R21 loss-2a)
			}
			if !errors.Is(err, quic.ErrHandshakeNotConfirmed) || time.Now().After(deadline) {
				return
			}
			select {
			case <-time.After(wait):
			case <-conn.Context().Done():
				return
			}
			wait = min(2*wait, 100*time.Millisecond)
		}
	}()
	return settled
}
