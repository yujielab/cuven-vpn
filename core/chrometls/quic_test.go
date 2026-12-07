package chrometls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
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
	c, err := QUICPersonaConfig(&quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 3 * time.Second}, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestQUICPersonaLayout runs the whole persona with a layout of several
// fragments, shuffled, with PINGs.
func TestQUICPersonaLayout(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	p, _ := persona.Builtin()
	p.Initial = persona.Initial{DCIDLength: 8, SCIDLength: 8, PacketSize: 1250, Fragments: [2]int{3, 6}, Shuffle: true, Pings: [2]int{1, 3}}
	for range 5 {
		conn, err := dialQUIC(t, addr, QUICOptions{Pin: pin, Persona: p})
		if err != nil {
			t.Fatal(err)
		}
		exporterMatches(t, conn)
		// uTLS does not report the group; the driver reads it from the
		// ServerHello (诊断 would otherwise show 「未知」).
		if g := conn.ConnectionState().TLS.CurveID; g != tls.X25519MLKEM768 {
			t.Fatalf("group %v", g)
		}
		conn.CloseWithError(0, "")
	}
	p.Initial.SCIDLength = 0
	if _, err := QUICPersonaConfig(&quic.Config{}, QUICOptions{Persona: p}); err == nil {
		t.Fatal("empty SCID accepted")
	}
}

func TestInitialLayoutFor(t *testing.T) {
	f := InitialLayoutFor(persona.Initial{Fragments: [2]int{2, 5}, Shuffle: true, Pings: [2]int{0, 2}}, func(b []byte) { rand.Read(b) })
	for _, length := range []int{1, 2, 3, 50, 1100} {
		for range 200 {
			l := f(length)
			n := len(l.Cuts) + 1
			if n > 5 || len(l.PingsBefore) > 2 || (l.Order != nil && len(l.Order) != n) {
				t.Fatalf("layout %+v", l)
			}
			prev := 0
			for _, c := range l.Cuts {
				if c <= prev || c >= length {
					t.Fatalf("length %d: cuts %v", length, l.Cuts)
				}
				prev = c
			}
		}
	}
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
	all := []rawParam{{4, []byte{0x44, 0}}, {5, []byte{0x41, 0}}, {6, []byte{0x41, 0}}, {7, []byte{0x41, 0}}, {8, []byte{0}},
		{9, []byte{3}}, {3, []byte{0x45, 0xac}}, {0x0e, []byte{4}}, {0x20, []byte{0x7f, 0xff}}}
	windows := persona.Windows{InitialMaxData: 0x400, InitialMaxStreamData: 0x100, InitialMaxStreamsUni: 3,
		MaxUDPPayloadSize: 1452, ActiveConnectionIDLimit: 4, MaxDatagramFrameSize: 16383}
	tp := persona.Transport{
		Order:        []uint64{persona.GreaseID, 0x4752, 4, 0x0f, 1, 5, 6, 7, 8, 9, 3, 0x0e, 0x20},
		Windows:      windows,
		GreaseLength: [2]int{2, 2},
		Opaque:       []persona.Opaque{{ID: 0x4752, Value: "6b3343cf"}},
	}
	program := TransportProgram(tp, func(b []byte) {
		for i := range b {
			b[i] = 3
		}
	})
	in := encodeParams(append([]rawParam{{27 + 31*9, []byte{1}}, {1, []byte{0x40, 0x10}}, {0x0f, []byte{9, 9}}}, all[1:]...)...)
	in = append(encodeParams(all[0]), in...)
	out, err := program(in)
	if err != nil {
		t.Fatal(err)
	}
	// GREASE id 27 + 31·N, N from eight random bytes over the varint range.
	greaseID := uint64(27 + 31*(0x0303030303030303%((quicvarint.Max-27)/31+1)))
	if greaseID > quicvarint.Max || quicvarint.Len(greaseID) != 8 {
		t.Fatalf("GREASE id %x", greaseID)
	}
	want := encodeParams(append([]rawParam{{greaseID, []byte{3, 3}}, {0x4752, []byte{0x6b, 0x33, 0x43, 0xcf}},
		all[0], {0x0f, []byte{9, 9}}, {1, []byte{0x40, 0x10}}}, all[1:]...)...)
	if !bytes.Equal(out, want) {
		t.Fatalf("program wrote %x, want %x", out, want)
	}
	// A parameter quic-go writes that the persona does not place is refused.
	if _, err := program(append(in, encodeParams(rawParam{0x0b, []byte{0x19}})...)); err == nil {
		t.Fatal("unplaced parameter accepted")
	}
	// A semantic value other than the persona's is refused.
	changed := encodeParams(append([]rawParam{{1, []byte{0x40, 0x10}}, {0x0f, []byte{9, 9}}, {4, []byte{0x44, 1}}}, all[1:]...)...)
	if _, err := program(changed); err == nil {
		t.Fatal("initial_max_data other than the persona's accepted")
	}
	// A listed parameter quic-go does not write is refused unless it is one
	// quic-go omits at its default.
	if _, err := program(encodeParams(rawParam{4, []byte{1}}, rawParam{0x0f, nil})); err == nil {
		t.Fatal("missing max_idle_timeout accepted")
	}
	dup := tp
	dup.Order = append(append([]uint64(nil), tp.Order...), 4)
	if _, err := TransportProgram(dup, func(b []byte) { rand.Read(b) })(in); err == nil {
		t.Fatal("order with a duplicate accepted")
	}
	if _, err := program([]byte{0x40}); err == nil {
		t.Fatal("truncated encoding accepted")
	}
}

// FuzzTransportProgram feeds arbitrary encodings to the built-in persona's
// program: it never panics, and whatever it accepts it re-encodes with every
// semantic parameter unchanged.
func FuzzTransportProgram(f *testing.F) {
	p, _ := persona.Builtin()
	program := TransportProgram(p.Transport, func(b []byte) { rand.Read(b) })
	f.Add([]byte{0x40, 0x10})
	f.Add(encodeParams(rawParam{4, []byte{1}}, rawParam{1, []byte{0x40, 0x10}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := program(data)
		if err != nil {
			return
		}
		in, _ := parseTransportParameters(data)
		got, err := parseTransportParameters(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range in {
			if isGreaseParam(p.id) {
				continue
			}
			if !slices.ContainsFunc(got, func(q rawParam) bool { return q.id == p.id && bytes.Equal(q.value, p.value) }) {
				t.Fatalf("parameter %#x changed or dropped", p.id)
			}
		}
	})
}

func TestTransportProgramChromiumFeatures(t *testing.T) {
	all := []rawParam{{4, []byte{0x44, 0}}, {5, []byte{0x41, 0}}, {6, []byte{0x41, 0}}, {7, []byte{0x41, 0}}, {8, []byte{0}},
		{9, []byte{3}}, {3, []byte{0x45, 0xac}}, {0x0e, []byte{4}}, {0x20, []byte{0x7f, 0xff}}, {0x0b, []byte{0x1a}}, {1, []byte{0x40, 0x10}}, {0x0f, nil}}
	tp := persona.Transport{
		Order:   []uint64{persona.GreaseID, 0x11, 4, 0x0f, 1, 5, 6, 7, 8, 9, 3, 0x20},
		Windows: persona.Windows{InitialMaxData: 0x400, InitialMaxStreamData: 0x100, InitialMaxStreamsUni: 3, MaxUDPPayloadSize: 1472, ActiveConnectionIDLimit: 4, MaxDatagramFrameSize: 65536},
		Shuffle: true, VersionInformation: true, Omit: []uint64{0x0b, 0x0e},
	}
	program := TransportProgram(tp, func(b []byte) { rand.Read(b) })
	orders := map[string]bool{}
	for range 50 {
		out, err := program(encodeParams(all...))
		if err != nil {
			t.Fatal(err)
		}
		got := tpOf(t, out)
		if _, ok := got[0x0e]; ok {
			t.Fatal("omitted active_connection_id_limit sent")
		}
		if _, ok := got[0x0b]; ok {
			t.Fatal("omitted max_ack_delay sent")
		}
		if v, _, _ := quicvarint.Parse(got[0x03]); v != 1472 {
			t.Fatalf("max_udp_payload_size %d", v)
		}
		if v, _, _ := quicvarint.Parse(got[0x20]); v != 65536 {
			t.Fatalf("max_datagram_frame_size %d", v)
		}
		vi := got[0x11]
		if len(vi) != 12 || !bytes.Equal(vi[:8], []byte{0, 0, 0, 1, 0, 0, 0, 1}) || vi[8]&0x0f != 0x0a || vi[11]&0x0f != 0x0a {
			t.Fatalf("version_information %x", vi)
		}
		params, _ := parseTransportParameters(out)
		var ids []byte
		for _, p := range params {
			ids = quicvarint.Append(ids, p.id%1000)
		}
		orders[string(ids)] = true
	}
	if len(orders) < 10 {
		t.Fatal("order not shuffled")
	}
	// Advertising less than quic-go writes is refused (only larger sizes may be advertised).
	tp.Windows.MaxUDPPayloadSize = 1400
	if _, err := TransportProgram(tp, func(b []byte) { rand.Read(b) })(encodeParams(all...)); err == nil {
		t.Fatal("smaller max_udp_payload_size accepted")
	}
}

// TestInitialPlanFor checks drawn plans: the pieces cover the ClientHello
// exactly once, every packet fits its room with the frame headers, counts
// stay in the persona's ranges, and plans differ between connections.
func TestInitialPlanFor(t *testing.T) {
	c := persona.Chaos{Packets: [2]int{2, 3}, Pieces: [2]int{3, 10}, Pings: [2]int{1, 6}, Paddings: [2]int{1, 4}, PaddingLength: [2]int{1, 270}}
	plan := InitialPlanFor(c, func(b []byte) { rand.Read(b) })
	seen := map[string]bool{}
	for _, n := range []int{300, 1695, 1729} {
		for range 300 {
			p := plan(n, 1180)
			if p == nil {
				t.Fatalf("n %d: no plan", n)
			}
			covered := make([]int, n)
			key := ""
			for _, packet := range p {
				used, pings, pads, fills := 0, 0, 0, 0
				for _, it := range packet {
					switch it.Kind {
					case quic.InitialCrypto:
						used += it.Length + 7
						for i := it.Offset; i < it.Offset+it.Length; i++ {
							covered[i]++
						}
						key += fmt.Sprint(it.Offset, ",")
					case quic.InitialPing:
						used++
						pings++
					case quic.InitialPadding:
						used += it.Length
						pads++
					case quic.InitialFill:
						fills++
					}
				}
				if used > 1180 || fills != 1 || pings < 1 || pings > 6 || pads < 1 || pads > 4 {
					t.Fatalf("packet uses %d bytes, %d fills, %d pings, %d paddings", used, fills, pings, pads)
				}
				key += "|"
			}
			for i, k := range covered {
				if k != 1 {
					t.Fatalf("n %d: byte %d covered %d times", n, i, k)
				}
			}
			seen[key] = true
		}
	}
	if len(seen) < 800 {
		t.Fatalf("only %d distinct plans of 900", len(seen))
	}
}

// TestInitialPlanChromiumLayout checks the layout Chromium's flights have (persona.Chaos.Head): the first packet
// carries the ClientHello's head, of a length in the range, and its tail, half the hello together; the second packet
// the middle; every byte once; pieces at least two per packet.
func TestInitialPlanChromiumLayout(t *testing.T) {
	c := persona.Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10}, Paddings: [2]int{1, 7},
		PaddingLength: [2]int{1, 162}, Head: [2]int{55, 86}}
	plan := InitialPlanFor(c, randomBytes)
	for _, n := range []int{1695, 1729} {
		for range 300 {
			p := plan(n, 1180)
			if p == nil || len(p) != 2 {
				t.Fatalf("n %d: plan %v", n, p)
			}
			owner := make([]int, n)
			for i := range owner {
				owner[i] = -1
			}
			pieces := [2]int{}
			for k, packet := range p {
				for _, it := range packet {
					if it.Kind != quic.InitialCrypto {
						continue
					}
					pieces[k]++
					for i := it.Offset; i < it.Offset+it.Length; i++ {
						if owner[i] != -1 {
							t.Fatalf("byte %d twice", i)
						}
						owner[i] = k
					}
				}
			}
			head := 0
			for head < n && owner[head] == 0 {
				head++
			}
			tail := n
			for tail > 0 && owner[tail-1] == 0 {
				tail--
			}
			first := head + n - tail
			for i := head; i < tail; i++ {
				if owner[i] != 1 {
					t.Fatalf("n %d: byte %d of the middle in packet %d", n, i, owner[i])
				}
			}
			if head < 55 || head > 86 || first < n/2-4 || first > n/2 || pieces[0] < 2 || pieces[1] < 1 {
				t.Fatalf("n %d: head %d, first packet %d bytes, pieces %v", n, head, first, pieces)
			}
		}
	}
}

// TestInitialPlanChaosProtector: with Splits, each packet is laid out as Chromium 158's chaos protection does
// (persona.Chaos.Splits). Every packet fits its room, the second one a byte less than the first with a 1-byte first
// packet number; the ClientHello is covered once in Chromium's head-and-tail / middle split; and the packets' frame
// counts fall where the 60 committed Chromium captures do (core/testdata/personas): 4–12 CRYPTO frames in the first
// packet, 3–11 in the second (a cut that draws a 1-byte piece is lost, so one fewer is possible), 2–10 PINGs, and
// 4.3–4.5 PADDING runs per packet on average once adjacent runs merge.
func TestInitialPlanChaosProtector(t *testing.T) {
	c := persona.Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10}, Paddings: [2]int{1, 7},
		PaddingLength: [2]int{1, 162}, Head: [2]int{55, 86}, Splits: [2]int{2, 10}}
	const room, draws = 1215, 4000
	plan := initialPlanFor(c, 1, randomBytes)
	var runs [2]int
	for d := range draws {
		n := 1692 + d%16
		p := plan(n, room)
		if len(p) != 2 {
			t.Fatalf("n %d: plan %v", n, p)
		}
		owner := make([]int, n)
		for i := range owner {
			owner[i] = -1
		}
		for k, packet := range p {
			var crypto, pings, fills, used int
			for _, it := range packet {
				switch it.Kind {
				case quic.InitialCrypto:
					crypto++
					used += itemLength(it)
					for i := it.Offset; i < it.Offset+it.Length; i++ {
						if owner[i] != -1 {
							t.Fatalf("n %d: byte %d twice", n, i)
						}
						owner[i] = k
					}
				case quic.InitialPing:
					pings++
					used++
				case quic.InitialPadding:
					used += it.Length
				case quic.InitialFill:
					fills++
				}
			}
			free := room - k
			// At least one cut lands (the first piece cut is longer than a byte); a later one can draw a 1-byte piece.
			if used > free || fills != 1 || crypto < 3-k || crypto > 12-k || pings < 2 || pings > 10 {
				t.Fatalf("n %d, packet %d: %d of %d bytes, %d fills, %d CRYPTO, %d PINGs", n, k, used, free, fills, crypto, pings)
			}
			// Runs on the wire: adjacent PADDING merge, and the fill is a run only if something is left for it.
			pad := false
			for _, it := range packet {
				if it.Kind == quic.InitialFill && used == free {
					continue
				}
				isPad := it.Kind == quic.InitialPadding || it.Kind == quic.InitialFill
				if isPad && !pad {
					runs[k]++
				}
				pad = isPad
			}
		}
		head := 0
		for head < n && owner[head] == 0 {
			head++
		}
		tail := n
		for tail > 0 && owner[tail-1] == 0 {
			tail--
		}
		for i := head; i < tail; i++ {
			if owner[i] != 1 {
				t.Fatalf("n %d: byte %d of the middle in packet %d", n, i, owner[i])
			}
		}
		if first := head + n - tail; head < 55 || head > 86 || first < n/2-4 || first > n/2 {
			t.Fatalf("n %d: head %d, first packet %d bytes", n, head, first)
		}
	}
	for k := range 2 {
		mean := float64(runs[k]) / draws
		t.Logf("packet %d: %.2f PADDING runs on average", k, mean)
		if mean < 4 || mean > 5 {
			t.Fatalf("packet %d: %.2f PADDING runs on average; Chromium's are 4.3–4.5", k, mean)
		}
	}
}

func TestServerHelloGroup(t *testing.T) {
	// A minimal ServerHello with key_share (X25519) after supported_versions.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0x13, 0x01, 0)
	exts := []byte{0, 43, 0, 2, 3, 4, 0, 51, 0, 6, 0, 29, 0, 2, 1, 2}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	msg := append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	if g, skip := serverHelloGroup(msg); g != 29 || skip != 0 {
		t.Fatalf("group %d, skip %d", g, skip)
	}
	for n := range len(msg) {
		if g, skip := serverHelloGroup(msg[:n]); g != 0 || skip != 0 {
			t.Fatalf("truncated at %d: group %d, skip %d", n, g, skip)
		}
	}
	// A cookie-only HelloRetryRequest is skipped whole.
	hrr := append([]byte{}, msg...)
	copy(hrr[4+2+32+4+2+6:], []byte{0, 44}) // key_share becomes cookie
	if g, skip := serverHelloGroup(hrr); g != 0 || skip != len(hrr) {
		t.Fatalf("cookie-only: group %d, skip %d", g, skip)
	}
	msg[0] = 1
	if g, skip := serverHelloGroup(msg); g != 0 || skip != 0 {
		t.Fatal("not a ServerHello: accepted")
	}
}

// TestInitialPlanRarelyFallsBack: a drawing that does not fit makes quic-go
// send the ClientHello in order, which stands out. With the committed
// persona and with the grammar's widest chaos ranges, a 1750-byte hello in
// 1150-byte rooms is planned in at least 99.5 % of first flights.
func TestInitialPlanRarelyFallsBack(t *testing.T) {
	data, err := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	widest := *p.Initial.Chaos
	widest.Pings, widest.Paddings, widest.PaddingLength = persona.Range{0, 16}, persona.Range{0, 12}, persona.Range{1, 300}
	for name, c := range map[string]persona.Chaos{"committed": *p.Initial.Chaos, "widest": widest} {
		plan := InitialPlanFor(c, randomBytes)
		failed := 0
		const runs = 4000
		for range runs {
			if plan(1750, 1150) == nil {
				failed++
			}
		}
		t.Logf("%s chaos ranges: %d of %d drawings fell back", name, failed, runs)
		if failed > runs/200 {
			t.Fatalf("%s: %d of %d drawings fell back to an in-order ClientHello", name, failed, runs)
		}
	}
}
