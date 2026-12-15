package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

var pqBoth = cuventransport.NegSetOf(cuventransport.NegPQR, cuventransport.NegPQI)

// TestPQRotationInCarrier (DESIGN19 PRIV-1): with pqi granted and a hybrid outer key exchange, the rotation rides
// the carrier's own connection, padded: the relay sees one PaddedSize request on the carrier's protocol and no
// second TCP connection, and the tunnel's first handshake uses the rotated key. PQInCarrierOnly is on, so a
// fallback to the separate connection would fail the test.
func TestPQRotationInCarrier(t *testing.T) {
	for _, test := range []struct {
		carrier  Carrier
		protocol string
		accepts  int32
		h2lite   bool
	}{{CarrierHTTPS3, "h3", 0, false}, {CarrierTCP, "h2", 1, false}, {CarrierTCP, "h2", 1, true}} {
		name := test.carrier.String()
		if test.h2lite {
			name += " h2lite"
		}
		t.Run(name, func(t *testing.T) {
			previous := tcpCarrierH2lite.Load()
			tcpCarrierH2lite.Store(test.h2lite || previous)
			defer tcpCarrierH2lite.Store(previous)
			env := startPQEnvWith(t, pqBoth)
			static := env.serverPSK(t)
			cfg := env.cfg
			cfg.Carriers = []Carrier{test.carrier}
			cfg.PQPresharedKeyRotation, cfg.PQInCarrierOnly = true, true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			if curve := client.KeyExchange(); curve != tls.X25519MLKEM768 {
				t.Fatalf("carrier key exchange %v, want X25519MLKEM768", curve)
			}
			if rotations, _ := env.helper.counts(); rotations != 1 {
				t.Fatalf("%d rotations", rotations)
			}
			want := []string{test.protocol + " " + strconv.Itoa(pqpsk.PaddedSize)}
			if got := env.routes.requests(); !slices.Equal(got, want) {
				t.Fatalf("the relay saw %q, want %q", got, want)
			}
			if n := env.accepts.Load(); n != test.accepts {
				t.Fatalf("%d TCP connections, want %d (the carrier's only)", n, test.accepts)
			}
			if got := env.serverPSK(t); got == static || got == "" {
				t.Fatal("the server still uses the static pre-shared key")
			}
			itestOpenUntilEnd(t, client)
		})
	}
}

// TestPQRevertInCarrier: the revert of a client with the switch off also rides the carrier, padded.
func TestPQRevertInCarrier(t *testing.T) {
	env := startPQEnvWith(t, pqBoth)
	stale := bytes.Repeat([]byte{0x5a}, 32)
	if err := env.server.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npreshared_key=%s\n",
		hex.EncodeToString(env.helper.client.Bytes()), hex.EncodeToString(stale))); err != nil {
		t.Fatal(err)
	}
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if _, reverts := env.helper.counts(); reverts != 1 {
		t.Fatalf("%d reverts", reverts)
	}
	want := []string{"h3 " + strconv.Itoa(pqpsk.PaddedSize)}
	if got := env.routes.requests(); !slices.Equal(got, want) {
		t.Fatalf("the relay saw %q, want %q", got, want)
	}
	if n := env.accepts.Load(); n != 0 {
		t.Fatalf("%d TCP connections, want none", n)
	}
	itestOpenUntilEnd(t, client)
}

// TestPQRotationInCarrierOnly: against a relay that grants pqr but not pqi, the rotation uses the separate
// connection (unpadded) unless PQInCarrierOnly is set; with it, Open fails closed and nothing reaches the
// rotation route or the WireGuard server.
func TestPQRotationInCarrierOnly(t *testing.T) {
	t.Run("fallback", func(t *testing.T) {
		env := startPQEnv(t, true)
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.PQPresharedKeyRotation = true
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		want := []string{"h2 " + strconv.Itoa(pqpsk.RotateSize)}
		if got := env.routes.requests(); !slices.Equal(got, want) {
			t.Fatalf("the relay saw %q, want %q", got, want)
		}
		if n := env.accepts.Load(); n != 1 {
			t.Fatalf("%d TCP connections, want the separate one", n)
		}
	})
	t.Run("in carrier only", func(t *testing.T) {
		env := startPQEnv(t, true)
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.PQPresharedKeyRotation, cfg.PQInCarrierOnly = true, true
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		tunnel, err := open(ctx, cfg, 1280, itestHealth())
		if err == nil {
			tunnel.Close()
			t.Fatal("the tunnel opened without an in-carrier rotation")
		}
		if !errors.Is(err, errPQInCarrier) {
			t.Fatalf("Open: %v, want the in-carrier-only refusal", err)
		}
		if got := env.routes.requests(); len(got) != 0 {
			t.Fatalf("the relay saw %q", got)
		}
		if n := env.accepts.Load(); n != 0 {
			t.Fatalf("%d TCP connections", n)
		}
		if last, err := lastHandshake(env.server.dev); err != nil || last != 0 {
			t.Fatalf("the server saw a handshake (%d, %v)", last, err)
		}
	})
}

// TestPQConnectTimeCell is PRIV-1's connect-time cell (DESIGN19 §5): Open's time to the first handshake with the
// switch off, on over the separate connection (pqr), and on in the carrier (pqi), over HTTPS/3 with 25 ms each way
// on QUIC and on TCP (which only the separate connection uses). CUVEN_PQ_CELL=N runs N opens per arm; it is
// skipped otherwise.
func TestPQConnectTimeCell(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("CUVEN_PQ_CELL"))
	if n <= 0 {
		t.Skip("set CUVEN_PQ_CELL=N to run the connect-time cell")
	}
	for _, arm := range []struct {
		name      string
		offer     cuventransport.NegSet
		on        bool
		alongside bool
	}{{"off", pqBoth, false, false}, {"on, separate connection", cuventransport.NegSetOf(cuventransport.NegPQR), true, false},
		{"on, in carrier", pqBoth, true, false}, {"alongside, in carrier", pqBoth, false, true}} {
		var times []time.Duration
		for range n {
			env := startPQEnvDelayed(t, arm.offer, 25*time.Millisecond)
			env.quic.delay.Store(int64(25 * time.Millisecond))
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierHTTPS3}
			cfg.PQPresharedKeyRotation = arm.on
			cfg.PQRotateAlongside, cfg.PQInCarrierOnly = arm.alongside, arm.alongside
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			start := time.Now()
			client, err := open(ctx, cfg, 1280, itestHealth())
			took := time.Since(start)
			cancel()
			if err != nil {
				t.Fatalf("%s: %v", arm.name, err)
			}
			client.Close()
			times = append(times, took)
		}
		slices.Sort(times)
		t.Logf("PQ connect cell, %s: n=%d median %v p95 %v", arm.name, n,
			times[len(times)/2].Round(100*time.Microsecond), times[(len(times)*95+99)/100-1].Round(100*time.Microsecond))
	}
}

// pqDelayTCP accepts on front and relays each connection to target, holding every chunk delay in each direction.
func pqDelayTCP(t *testing.T, front net.Listener, target string, delay time.Duration) {
	t.Helper()
	var workers sync.WaitGroup
	t.Cleanup(func() {
		front.Close()
		workers.Wait()
	})
	pipe := func(dst, src net.Conn) {
		type chunk struct {
			at   time.Time
			data []byte
		}
		queue := make(chan chunk, 1024)
		workers.Go(func() {
			defer dst.Close()
			failed := false
			for c := range queue {
				// After a write error keep draining, so the reader never blocks on a full queue.
				if failed {
					continue
				}
				time.Sleep(time.Until(c.at))
				if _, err := dst.Write(c.data); err != nil {
					failed = true
					src.Close()
				}
			}
		})
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				queue <- chunk{at: time.Now().Add(delay), data: bytes.Clone(buf[:n])}
			}
			if err != nil {
				close(queue)
				return
			}
		}
	}
	workers.Go(func() {
		for {
			client, err := front.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp4", target)
			if err != nil {
				client.Close()
				continue
			}
			workers.Go(func() { pipe(server, client) })
			workers.Go(func() { pipe(client, server) })
		}
	})
}

// failingSide is a carrier whose side request fails.
type failingSide struct{ calls *int }

func (failingSide) sideSession() cuventransport.TLSSession {
	return cuventransport.TLSSession{ExportKeyingMaterial: func(_ string, _ []byte, n int) ([]byte, error) {
		return make([]byte, n), nil
	}}
}
func (failingSide) sideAuthorization([]byte) (string, error) { return "Bearer test", nil }
func (s failingSide) sideRoundTrip(context.Context, string, string, []byte, int) (int, []byte, error) {
	*s.calls++
	return 0, nil, errors.New("carrier swapped")
}

// TestPQInCarrierFailure: after a failed in-carrier request the separate connection is tried only without
// PQInCarrierOnly.
func TestPQInCarrierFailure(t *testing.T) {
	for _, only := range []bool{true, false} {
		calls, dialed := 0, false
		side := failingSide{calls: &calls}
		r := &pqRotator{
			inCarrier:     func() (sideRequester, bool) { return side, true },
			inCarrierOnly: only,
			endpoint: func() netip.AddrPort {
				dialed = true
				return netip.MustParseAddrPort("127.0.0.1:1")
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		_, err := r.request(ctx, pqpsk.OpRevert, func([]byte) ([]byte, error) { return []byte{pqpsk.OpRevert}, nil })
		cancel()
		if err == nil || calls != 1 || dialed == only {
			t.Fatalf("in carrier only %v: err %v, %d side requests, separate dialed %v", only, err, calls, dialed)
		}
	}
}

// TestPQInCarrierNeedsHybridGroup (R1): with pqi granted but the carrier's handshake limited to X25519, the
// rotation never rides the carrier: without PQInCarrierOnly it uses the separate connection (unpadded), with it
// Open fails closed; the relay sees no padded request in either case.
func TestPQInCarrierNeedsHybridGroup(t *testing.T) {
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		for _, only := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v only=%v", carrier, only), func(t *testing.T) {
				env := startPQEnvCurves(t, pqBoth, 0, []tls.CurveID{tls.X25519})
				cfg := env.cfg
				cfg.Carriers = []Carrier{carrier}
				cfg.PQPresharedKeyRotation, cfg.PQInCarrierOnly = true, only
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				client, err := open(ctx, cfg, 1280, itestHealth())
				for _, seen := range env.routes.requests() {
					if seen == "h3 "+strconv.Itoa(pqpsk.PaddedSize) || seen == "h2 "+strconv.Itoa(pqpsk.PaddedSize) {
						t.Fatalf("a padded request rode an X25519-only carrier: %q", env.routes.requests())
					}
				}
				if only {
					if err == nil {
						client.Close()
						t.Fatal("the tunnel opened without a hybrid outer handshake")
					}
					if !errors.Is(err, errPQInCarrier) {
						t.Fatalf("Open: %v, want the in-carrier-only refusal", err)
					}
					if got := env.routes.requests(); len(got) != 0 {
						t.Fatalf("the relay saw %q", got)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if curve := client.KeyExchange(); curve != tls.X25519 {
					t.Fatalf("carrier key exchange %v, want X25519 (the relay is limited to it)", curve)
				}
				want := []string{"h2 " + strconv.Itoa(pqpsk.RotateSize)}
				if got := env.routes.requests(); !slices.Equal(got, want) {
					t.Fatalf("the relay saw %q, want the separate connection's %q", got, want)
				}
			})
		}
	}
}
