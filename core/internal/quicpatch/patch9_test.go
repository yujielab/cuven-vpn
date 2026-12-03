package quicpatch

import (
	"testing"

	"github.com/quic-go/quic-go"
)

func TestInitialDestinationConnectionIDLength(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	for _, l := range []int{8, 13, 20} {
		_, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialDestinationConnectionIDLength: l})
		first := rec.datagrams()[0]
		_ = first
		p, err := openClientInitial(rec.raw()[0])
		if err != nil {
			t.Fatal(err)
		}
		if len(p.dcid) != l {
			t.Fatalf("DCID of %d bytes, want %d", len(p.dcid), l)
		}
	}
	if _, err := quic.DialAddr(t.Context(), server.String(), clientTLS(), &quic.Config{InitialDestinationConnectionIDLength: 4}); err == nil {
		t.Fatal("DCID length 4 accepted")
	}
}

// TestInitialLayout splits the ClientHello into three fragments, writes them
// in reverse with PINGs around them, and checks the handshake still works
// and the first Initial carries exactly that layout.
func TestInitialLayout(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	layout := func(n int) quic.InitialLayout {
		return quic.InitialLayout{Cuts: []int{n / 3, 2 * n / 3}, Order: []int{2, 0, 1}, PingsBefore: []int{0, 2}}
	}
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialLayout: layout})
	exchange(t, conn, 4<<10, 2, 100)
	p, err := openClientInitial(rec.raw()[0])
	if err != nil {
		t.Fatal(err)
	}
	frames, err := initialFrames(p.payload)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []byte
	var offsets []uint64
	var total uint64
	for _, f := range frames {
		if f.kind == 0 {
			continue
		}
		kinds = append(kinds, f.kind)
		if f.kind == 6 {
			offsets = append(offsets, f.offset)
			total += f.length
		}
	}
	want := []byte{1, 6, 6, 1, 6}
	if string(kinds) != string(want) {
		t.Fatalf("frames %v, want PING CRYPTO CRYPTO PING CRYPTO", kinds)
	}
	// The layout cut the data at n/3 and 2n/3 and wrote fragment 2 first.
	if offsets[0] != 2*total/3 || offsets[1] != 0 || offsets[2] != total/3 {
		t.Fatalf("CRYPTO offsets %v of %d bytes", offsets, total)
	}
	if rec.datagrams()[0].size != 1280 {
		t.Fatalf("first Initial datagram %d bytes", rec.datagrams()[0].size)
	}
}

// TestInitialLayoutInvalidIsIgnored checks that a layout that does not fit
// the data leaves the packet whole.
func TestInitialLayoutInvalidIsIgnored(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	for _, bad := range []quic.InitialLayout{
		{Cuts: []int{0}}, {Cuts: []int{1 << 20}}, {Cuts: []int{10, 5}}, {Order: []int{1}}, {Cuts: []int{5}, Order: []int{0, 0}},
		{PingsBefore: []int{9}},
	} {
		conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialLayout: func(int) quic.InitialLayout { return bad }})
		exchange(t, conn, 1<<10, 0, 0)
		p, err := openClientInitial(rec.raw()[0])
		if err != nil {
			t.Fatal(err)
		}
		frames, _ := initialFrames(p.payload)
		crypto := 0
		for _, f := range frames {
			if f.kind == 6 {
				crypto++
			}
			if f.kind == 1 {
				t.Fatalf("layout %+v: PING written", bad)
			}
		}
		if crypto != 1 {
			t.Fatalf("layout %+v: %d CRYPTO frames", bad, crypto)
		}
	}
}

// TestInitialPacketNumber: the client's first Initial carries the configured
// packet number, and the connection works.
func TestInitialPacketNumber(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialPacketNumber: 1})
	exchange(t, conn, 4<<10, 1, 100)
	if pn := initialPacketNumber(t, rec.raw()[0]); pn != 1 {
		t.Fatalf("first packet number %d", pn)
	}
	if _, err := quic.DialAddr(t.Context(), "127.0.0.1:1", nil, &quic.Config{InitialPacketNumber: 17}); err == nil {
		t.Fatal("packet number 17 accepted")
	}
}

func initialPacketNumber(t *testing.T, d []byte) uint64 {
	t.Helper()
	p, err := openClientInitial(d)
	if err != nil {
		t.Fatal(err)
	}
	return p.number
}
