package quicpatch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
)

// chromiumLikePlan cuts the ClientHello into six pieces and spreads them
// over two packets out of order, with PINGs, PADDING runs and a fill run,
// the way Chromium's chaos protection does.
func chromiumLikePlan(n, room int) [][]quic.InitialItem {
	a, b, c, d, e := n/6, 2*n/6, 3*n/6, 4*n/6, 5*n/6
	return [][]quic.InitialItem{
		{
			{Kind: quic.InitialPadding, Length: 53}, {Kind: quic.InitialPing},
			{Kind: quic.InitialCrypto, Offset: e, Length: n - e},
			{Kind: quic.InitialFill}, {Kind: quic.InitialPing},
			{Kind: quic.InitialCrypto, Offset: 0, Length: a},
			{Kind: quic.InitialCrypto, Offset: c, Length: d - c},
		},
		{
			{Kind: quic.InitialCrypto, Offset: b, Length: c - b}, {Kind: quic.InitialPing}, {Kind: quic.InitialPing},
			{Kind: quic.InitialPadding, Length: 30},
			{Kind: quic.InitialCrypto, Offset: a, Length: b - a},
			{Kind: quic.InitialFill},
			{Kind: quic.InitialCrypto, Offset: d, Length: e - d},
		},
	}
}

// summary lists a packet's frames: C<offset>, P (PING), and _ for each PADDING run.
func summary(fs []frame) string {
	var out string
	for _, f := range fs {
		switch f.kind {
		case 6:
			out += fmt.Sprintf("C%d ", f.offset)
		case 1:
			out += "P "
		case 0:
			out += "_ "
		}
	}
	return out
}

func TestInitialPlan(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	var length int
	plan := func(n, room int) [][]quic.InitialItem { length = n; return chromiumLikePlan(n, room) }
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1250, InitialPlan: plan})
	exchange(t, conn, 4<<10, 1, 100)
	raw := rec.raw()
	n := length
	a, b, c, d, e := n/6, 2*n/6, 3*n/6, 4*n/6, 5*n/6
	want := []string{
		fmt.Sprintf("_ P C%d _ P C0 C%d ", e, c),
		fmt.Sprintf("C%d P P _ C%d _ C%d ", b, a, d),
	}
	for i, w := range want {
		if len(raw[i]) != 1250 {
			t.Fatalf("Initial %d: %d bytes", i, len(raw[i]))
		}
		p, err := openClientInitialWith(raw[i], firstDCID(raw[0]))
		if err != nil {
			t.Fatal(err)
		}
		fs, err := initialFrames(p.payload)
		if err != nil {
			t.Fatal(err)
		}
		if got := summary(fs); got != w {
			t.Fatalf("Initial %d: %q, want %q", i, got, w)
		}
	}
}

// TestInitialPlanInvalidFallsBack checks that a plan that does not cover the
// ClientHello once is replaced by in-order packets and the handshake works.
func TestInitialPlanInvalidFallsBack(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	for name, plan := range map[string]func(int, int) [][]quic.InitialItem{
		"gap": func(n, _ int) [][]quic.InitialItem {
			return [][]quic.InitialItem{{{Kind: quic.InitialCrypto, Offset: 1, Length: n - 1}}}
		},
		"overlap": func(n, _ int) [][]quic.InitialItem {
			return [][]quic.InitialItem{{{Kind: quic.InitialCrypto, Offset: 0, Length: n / 2}}, {{Kind: quic.InitialCrypto, Offset: 0, Length: n}}}
		},
		"too big": func(n, _ int) [][]quic.InitialItem {
			return [][]quic.InitialItem{{{Kind: quic.InitialCrypto, Offset: 0, Length: n}}}
		},
		"two fills": func(n, _ int) [][]quic.InitialItem {
			return [][]quic.InitialItem{{{Kind: quic.InitialFill}, {Kind: quic.InitialFill}, {Kind: quic.InitialCrypto, Length: n}}}
		},
	} {
		conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, InitialPlan: plan})
		exchange(t, conn, 1<<10, 0, 0)
		p, err := openClientInitial(rec.raw()[0])
		if err != nil {
			t.Fatal(err)
		}
		fs, _ := initialFrames(p.payload)
		if s := summary(fs); s != "_ C0 " && s != "C0 " {
			t.Fatalf("%s: first Initial %q, want in-order data", name, s)
		}
	}
}

// TestInitialPlanQlog: the plan's PADDING and fill runs are not qlog frames;
// a qlog trace of a planned flight must not crash the writer.
func TestInitialPlanQlog(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QLOGDIR", dir)
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, _ := dial(t, server, &quic.Config{
		EnableDatagrams: true, InitialPacketSize: 1250, InitialPlan: chromiumLikePlan,
		Tracer: qlog.DefaultConnectionTracer,
	})
	exchange(t, conn, 4<<10, 1, 100)
	conn.CloseWithError(0, "")
	deadline := time.Now().Add(5 * time.Second)
	for {
		files, _ := filepath.Glob(filepath.Join(dir, "*client*"))
		if len(files) > 0 {
			if data, _ := os.ReadFile(files[0]); bytes.Contains(data, []byte("connection_closed")) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no complete client qlog")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// firstDCID is the DCID of a client's first Initial datagram.
func firstDCID(d []byte) []byte { return d[6 : 6+int(d[5])] }
