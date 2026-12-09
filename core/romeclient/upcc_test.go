package romeclient

import (
	"context"
	"crypto/tls"
	"reflect"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// up-cc names the uplink's sender as -rome-quic-cc names the downlink's; bare it is bbrq, unknown it is off.
func TestUpCCName(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for _, tc := range []struct{ set, want string }{
		{"", romecc.LossTol}, {"builtin=off", ""}, {"up-cc=off", ""}, {"builtin=off,cc-rttconfirm", ""}, {"up-cc", romecc.BBRQ}, {"up-cc=losstol", romecc.LossTol},
		{"up-cc=bbr1", romecc.BBR1}, {"up-cc=newreno", romecc.NewReno}, {"up-cc=brutal", ""}, // built in: losstol
	} {
		exp.Set(tc.set)
		if got := upCCName(); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.set, got, tc.want)
		}
	}
}

// With up-cc, carrier Q installs romecc's sender once the handshake is confirmed (the first attempts may come
// before the server's HANDSHAKE_DONE); without it the uplink keeps BBRv1 and nothing is installed.
func TestCarrierQUpCC(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	type result struct {
		ctrl congestion.Controller
		err  error
	}
	got := make(chan result, 64)
	saved := setUpCC
	setUpCC = func(c *quic.Conn, ctrl congestion.Controller) error {
		err := saved(c, ctrl)
		got <- result{ctrl, err}
		return err
	}
	t.Cleanup(func() { setUpCC = saved })
	s := startQServer(t, []tls.CurveID{tls.X25519MLKEM768})
	for _, tc := range []struct {
		set  string
		want congestion.Controller
	}{{"up-cc=losstol,cc-rttconfirm", &losstol.BBR1{}}, {"builtin=off", nil}, {"", &losstol.BBR1{}},
		// the final row's client list: every session's switches together
		{"pipeline,early-flows,recover-keep,udpfec,up-cc=losstol,cc-rttconfirm,cc-drain,cc-lt-police", &losstol.BBR1{}}} {
		exp.Set(tc.set)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		conn, err := dialCarrier(ctx, s.config(false), CarrierQ, s.addr, nil, nil)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == nil {
			select {
			case r := <-got:
				t.Errorf("%q: installed %T", tc.set, r.ctrl)
			case <-time.After(300 * time.Millisecond):
			}
		} else {
			deadline := time.After(5 * time.Second)
		wait:
			for {
				select {
				case r := <-got:
					if r.err == nil {
						if reflect.TypeOf(r.ctrl) != reflect.TypeOf(tc.want) {
							t.Errorf("%q: installed %T, want %T", tc.set, r.ctrl, tc.want)
						}
						break wait
					}
					if r.err != quic.ErrHandshakeNotConfirmed {
						t.Fatalf("%q: %v", tc.set, r.err)
					}
				case <-deadline:
					t.Fatalf("%q: no sender installed", tc.set)
				}
			}
		}
		conn.Close()
	}
}
