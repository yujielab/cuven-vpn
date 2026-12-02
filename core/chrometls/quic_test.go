package chrometls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// quicServer accepts QUIC connections with ALPN h3 and writes 32 bytes of
// exporter output on the first stream the client opens.
func quicServer(t *testing.T, config *tls.Config) net.Addr {
	t.Helper()
	config = config.Clone()
	config.NextProtos = []string{"h3"}
	config.MinVersion = tls.VersionTLS13
	ln, err := quic.ListenAddr("127.0.0.1:0", config, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				state := conn.ConnectionState()
				ekm, _ := state.ExportKeyingMaterial(testLabel, nil, 32)
				stream.Write(ekm)
				stream.Close()
			}()
		}
	}()
	return ln.Addr()
}

func personaQUICConfig(t *testing.T, o QUICOptions) *quic.Config {
	p, err := o.persona()
	if err != nil {
		t.Fatal(err)
	}
	c := &quic.Config{
		ClientTLSDriver:           QUICDriver(o),
		TransportParameterProgram: TransportProgram(p.Transport, func(b []byte) { rand.Read(b) }),
		EnableDatagrams:           true,
		HandshakeIdleTimeout:      3 * time.Second,
	}
	ApplyQUICWindows(c, p)
	return c
}

func dialQUIC(t *testing.T, addr net.Addr, o QUICOptions) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return quic.DialAddr(ctx, addr.String(), &tls.Config{ServerName: "relay.test", NextProtos: []string{"h3"}}, personaQUICConfig(t, o))
}

func exporterMatches(t *testing.T, conn *quic.Conn) {
	t.Helper()
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stream.Write([]byte{0})
	theirs := make([]byte, 32)
	if _, err := io.ReadFull(stream, theirs); err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	ours, err := state.ExportKeyingMaterial(testLabel, nil, 32)
	if err != nil || !bytes.Equal(ours, theirs) {
		t.Fatalf("exporter %x, server %x (%v)", ours, theirs, err)
	}
	// What the carriers use: the session view takes the driver's exporter.
	session := cuventransport.TLSSessionFromQUIC(state)
	viaSession, err := session.ExportKeyingMaterial(testLabel, nil, 32)
	if err != nil || !bytes.Equal(viaSession, theirs) {
		t.Fatalf("TLSSessionFromQUIC exporter %x (%v)", viaSession, err)
	}
	if state.TLS.Version != tls.VersionTLS13 || state.TLS.NegotiatedProtocol != "h3" || !state.TLS.HandshakeComplete {
		t.Fatalf("state %+v", state.TLS)
	}
}

func TestQUICDriverHandshakeExporterAndResumption(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	cache := utls.NewLRUClientSessionCache(4)
	o := QUICOptions{Pin: pin, SessionCache: cache}
	conn, err := dialQUIC(t, addr, o)
	if err != nil {
		t.Fatal(err)
	}
	exporterMatches(t, conn)
	time.Sleep(50 * time.Millisecond) // the session ticket
	conn.CloseWithError(0, "")

	again, err := dialQUIC(t, addr, o)
	if err != nil {
		t.Fatal(err)
	}
	defer again.CloseWithError(0, "")
	if !again.ConnectionState().TLS.DidResume {
		t.Fatal("did not resume")
	}
	exporterMatches(t, again)
	if again.ConnectionState().Used0RTT {
		t.Fatal("0-RTT used")
	}
}

func TestQUICDriverPin(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	wrong := bytes.Clone(pin)
	wrong[0] ^= 1
	if conn, err := dialQUIC(t, addr, QUICOptions{Pin: wrong}); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("pin mismatch accepted")
	}
	// A resumed session whose stored leaf does not match is refused too:
	// store from a, resume against b (same ticket key, other certificate).
	key := [32]byte{1}
	configA, _, pinA := newServerTLS(t)
	configA.SessionTicketKey = key
	configB, _, pinB := newServerTLS(t)
	configB.SessionTicketKey = key
	a, b := quicServer(t, configA), quicServer(t, configB)
	store := func() utls.ClientSessionCache {
		cache := utls.NewLRUClientSessionCache(4)
		conn, err := dialQUIC(t, a, QUICOptions{Pin: pinA, SessionCache: cache})
		if err != nil {
			t.Fatal(err)
		}
		exporterMatches(t, conn)
		time.Sleep(50 * time.Millisecond)
		conn.CloseWithError(0, "")
		return cache
	}
	// Both servers are dialed as relay.test, so they share the cache entry.
	// With a's pin, b resumes a's session: the session is offered.
	conn, err := dialQUIC(t, b, QUICOptions{Pin: pinA, SessionCache: store()})
	if err != nil {
		t.Fatal(err)
	}
	resumed := conn.ConnectionState().TLS.DidResume
	conn.CloseWithError(0, "")
	if !resumed {
		t.Fatal("did not resume with the stored leaf's pin")
	}
	// With b's own pin the stored leaf (a's) is refused.
	if conn, err := dialQUIC(t, b, QUICOptions{Pin: pinB, SessionCache: store()}); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("stored leaf of another certificate accepted")
	}
}

func TestQUICDriverFactoryErrorFailsHandshake(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	c := personaQUICConfig(t, QUICOptions{Pin: pin})
	c.ClientTLSDriver = func(*tls.Config) (quic.ClientTLSDriver, error) { return nil, errors.New("no") }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if conn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{ServerName: "relay.test"}, c); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("dialed without a driver")
	}
}

func encodeParams(params ...rawParam) []byte {
	var b []byte
	for _, p := range params {
		b = quicvarint.Append(b, p.id)
		b = quicvarint.Append(b, uint64(len(p.value)))
		b = append(b, p.value...)
	}
	return b
}

func TestTransportProgram(t *testing.T) {
	tp := persona.Transport{
		Order:        []uint64{persona.GreaseID, 0x4752, 4, 0x0f, 1},
		GreaseLength: [2]int{2, 2},
		Opaque:       []persona.Opaque{{ID: 0x4752, Value: "6b3343cf"}},
	}
	program := TransportProgram(tp, func(b []byte) {
		for i := range b {
			b[i] = 3
		}
	})
	in := encodeParams(rawParam{27 + 31*9, []byte{1}}, rawParam{1, []byte{0x40, 0x10}}, rawParam{4, []byte{0x44, 0}}, rawParam{0x0f, []byte{9, 9}})
	out, err := program(in)
	if err != nil {
		t.Fatal(err)
	}
	want := encodeParams(rawParam{27 + 31*3, []byte{3, 3}}, rawParam{0x4752, []byte{0x6b, 0x33, 0x43, 0xcf}},
		rawParam{4, []byte{0x44, 0}}, rawParam{0x0f, []byte{9, 9}}, rawParam{1, []byte{0x40, 0x10}})
	if !bytes.Equal(out, want) {
		t.Fatalf("program wrote %x, want %x", out, want)
	}
	// A parameter quic-go writes that the persona does not place is refused.
	if _, err := program(append(in, encodeParams(rawParam{0x20, []byte{0x40, 0x10}})...)); err == nil {
		t.Fatal("unplaced parameter accepted")
	}
	// A listed parameter quic-go does not write is refused unless it is one
	// quic-go omits at its default.
	if _, err := program(encodeParams(rawParam{4, []byte{1}}, rawParam{0x0f, nil})); err == nil {
		t.Fatal("missing max_idle_timeout accepted")
	}
	if _, err := program([]byte{0x40}); err == nil {
		t.Fatal("truncated encoding accepted")
	}
}
