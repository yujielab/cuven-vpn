package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/h2lite"
)

func init() {
	// CUVEN_TCP_H2LITE=1 runs the whole package with the TCP carrier on h2lite (the interop half of its oracle).
	if os.Getenv("CUVEN_TCP_H2LITE") == "1" {
		tcpCarrierH2lite.Store(true)
	}
}

// firstFlight is what a relay sees of a carrier's opening: the TLS writes (record batches) the client made up to and
// including the HEADERS frame, and the frames' types and lengths.
type firstFlight struct {
	writes []int
	frames []string
}

// captureFirstFlight dials a carrier against a server that records the client's first flight and never answers.
func captureFirstFlight(t *testing.T, useH2lite bool) firstFlight {
	t.Helper()
	previous := tcpCarrierH2lite.Load()
	tcpCarrierH2lite.Store(useH2lite)
	defer tcpCarrierH2lite.Store(previous)
	serverTLS, roots, _ := newTLSConfig(t, "relay.test")
	serverTLS.NextProtos = []string{"h2"}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	frames := make(chan []string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(h2lite.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return
		}
		fr := h2lite.NewFrameReader(conn, 1<<20)
		var seen []string
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				frames <- seen
				return
			}
			seen = append(seen, fmt.Sprintf("type=%d flags=%d length=%d", f.Type, f.Flags, f.Length))
			if f.Type != h2lite.FrameHeaders {
				seen = append(seen, fmt.Sprintf("payload=%x", f.Payload))
			}
			if f.Type == h2lite.FrameHeaders {
				// The authorization value is random per connection, so its Huffman length varies: instead of the
				// length, record whether h2lite's default encoding of the same fields, in the order received, has
				// the block's length.
				var fields []h2lite.HeaderField
				h2lite.NewDecoder(4096, 1<<20).Decode(f.Payload, func(field h2lite.HeaderField) error {
					fields = append(fields, field)
					return nil
				})
				reencoded := h2lite.NewEncoder(4096).AppendBlock(nil, fields)
				// Names and values in order, the random authorization replaced by its length.
				var named []string
				for _, field := range fields {
					value := field.Value
					if field.Name == "authorization" {
						value = fmt.Sprintf("<%d bytes>", len(value))
					}
					named = append(named, field.Name+"="+value)
				}
				sort.Strings(named) // x/net writes regular fields in map order
				seen[len(seen)-1] = fmt.Sprintf("type=%d flags=%d fields=%v same-length-as-h2lite-encoding=%v",
					f.Type, f.Flags, named, len(reencoded) == len(f.Payload))
				frames <- seen
				return
			}
		}
	}()
	key := bytes.Repeat([]byte{7}, cuventransport.KeySize)
	options := tcpDialOptions{
		endpoint: listener.Addr().(*net.TCPAddr).AddrPort(), authority: "relay.test:443", serverName: "relay.test",
		roots: roots, relayKey: key,
		client: cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{7}, CoverLevel: 1},
	}
	carrier, err := dialTCPCarrier(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	recorder := &writeRecorder{Conn: carrier.counter.Conn}
	carrier.counter.Conn = recorder
	authorized := make(chan struct{})
	go func() {
		defer close(authorized)
		carrier.authorize(context.Background()) // ends when the carrier closes
	}()
	defer func() {
		carrier.Close()
		<-authorized
	}()
	var flight firstFlight
	select {
	case flight.frames = <-frames:
	case <-time.After(5 * time.Second):
		t.Fatal("no first flight")
	}
	flight.writes = recorder.sizes()
	return flight
}

type writeRecorder struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (w *writeRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, len(p))
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func (w *writeRecorder) sizes() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.writes)
}

// TestTCPCarrierH2liteFirstFlight: on h2lite the carrier's opening has the same frames, flags and lengths as on x/net,
// so moving the carrier to h2lite changes nothing an observer of record lengths can see.
func TestTCPCarrierH2liteFirstFlight(t *testing.T) {
	xnet, mine := captureFirstFlight(t, false), captureFirstFlight(t, true)
	if len(mine.frames) == 0 || !strings.HasSuffix(mine.frames[len(mine.frames)-1], "same-length-as-h2lite-encoding=true") {
		t.Errorf("x/net's HEADERS block is not the length of h2lite's encoding: %v", xnet.frames)
	}
	if !slices.Equal(xnet.frames, mine.frames) {
		t.Errorf("frames:\n x/net  %v\n h2lite %v", xnet.frames, mine.frames)
	}
	// The second write holds the HEADERS, whose length varies with the random authorization: compare the first.
	// Writes after those two are teardown, whose timing races the server's close.
	if len(xnet.writes) < 2 || len(mine.writes) < 2 || xnet.writes[0] != mine.writes[0] {
		t.Errorf("TLS writes (bytes on the wire per write):\n x/net  %v\n h2lite %v", xnet.writes, mine.writes)
	}
}

// TestTCPCarrierFirstFlightPadding: with the switch the request's HEADERS are padded by a varying amount, and the
// relay (Go's standard server, as every relay today) still accepts the carrier.
func TestTCPCarrierFirstFlightPadding(t *testing.T) {
	for _, on := range []bool{false, true} {
		tcpFirstFlightPadding.Store(on)
		pads := map[int]bool{}
		for range 8 {
			pads[firstFlightPad()] = true
		}
		if on != (len(pads) > 1) || (!on && !pads[0]) {
			t.Errorf("padding %v: pads %v", on, pads)
		}
	}
	defer tcpFirstFlightPadding.Store(false)
	previous := tcpCarrierH2lite.Load()
	tcpCarrierH2lite.Store(true)
	defer tcpCarrierH2lite.Store(previous)
	s := tcpStartFrameServer(t)
	carrier, err := dialTCPCarrier(t.Context(), s.options)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	if _, err := carrier.authorize(t.Context()); err != nil {
		t.Fatalf("a padded request was refused: %v", err)
	}
}

// TestTCPCarrierH2liteNegotiation: with h2lite the carrier reads the relay's grants, Relay-X (WP-NEG) included,
// exactly as x/net's path does on the same relay (both call storeRelayFeatures).
func TestTCPCarrierH2liteNegotiation(t *testing.T) {
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{MaxCoverLevel: 1})
	o := relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}, CoverLevel: 2})
	reference, _ := tcpOpen(t, o)
	want := reference.relayFeatures()
	if !want.Present || !want.X.Present || want.CoverLevel != 1 {
		t.Fatalf("x/net's carrier read %+v: not the negotiation this test needs", want)
	}
	reference.Close()

	tcpCarrierH2lite.Store(true)
	t.Cleanup(func() { tcpCarrierH2lite.Store(false) })
	o.client.SessionID = [cuventransport.SessionIDSize]byte{2}
	carrier, codec := tcpOpen(t, o)
	if _, ok := carrier.client.(*h2lite.ClientConn); !ok {
		t.Fatalf("the carrier runs on %T, not h2lite", carrier.client)
	}
	if got := carrier.relayFeatures(); !reflect.DeepEqual(got, want) {
		t.Fatalf("relay features over h2lite %+v, over x/net %+v", got, want)
	}
	tcpProbe(t, carrier, codec)
}
