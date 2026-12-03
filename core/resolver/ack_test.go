package resolver

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestHTTPDiscard(t *testing.T) {
	for name, c := range map[string]struct {
		parts []string
		want  discardResult
	}{
		"length split":  {[]string{"POST /c HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n01234", "56789"}, discardDone},
		"length short":  {[]string{"POST /c HTTP/1.1\r\nContent-Length: 10\r\n\r\n0123"}, discardMore},
		"head split":    {[]string{"POST /c HTTP/1.1\r\nConte", "nt-Length: 2\r\n\r", "\nab"}, discardDone},
		"no body":       {[]string{"GET /p?e=1 HTTP/1.1\r\nHost: a\r\n\r\n"}, discardDone},
		"chunked":       {[]string{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhel", "lo\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n"}, discardDone},
		"chunked open":  {[]string{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"}, discardMore},
		"bad length":    {[]string{"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"}, discardBad},
		"not HTTP":      {[]string{"\x16\x03\x01 hello\r\n\r\n"}, discardBad},
		"gzip encoding": {[]string{"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"}, discardBad},
		"bad chunk":     {[]string{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"}, discardBad},
	} {
		var d httpDiscard
		got := discardMore
		for _, p := range c.parts {
			if got = d.feed([]byte(p)); got != discardMore {
				break
			}
		}
		if got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// TestAcceptAndDiscard is DESIGN13 §3.10's oracle in process: Go's net/http client on a gVisor device stack posts a
// multi-segment body to a real server; the first request segment is adopted, the rest taken, the server reset and
// its packets dropped. The client must read "204 No Content" without an error, every body byte acknowledged, and the
// server must never receive the complete request.
func TestAcceptAndDiscard(t *testing.T) {
	device := netip.MustParseAddr("10.7.0.2")
	collector := netip.MustParseAddr("203.0.113.7")
	devStack := tunneltest.NewPeer(t, device)
	server := tunneltest.NewPeer(t, collector)
	r := newTest(t, &fakeUpstream{}, nil)

	var serverGotBody atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n, _ := io.Copy(io.Discard, req.Body)
		serverGotBody.Store(n)
		w.WriteHeader(200)
	})}
	l := server.ListenTCP(t, netip.AddrPortFrom(collector, 80))
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	var adopted atomic.Bool
	var resets atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// device → "tunnel": the shield's role, adopting the first segment with payload.
	go func() {
		for {
			p := devStack.ReadPacket(ctx)
			if p == nil {
				return
			}
			var ip ipPacket
			if parseIP(p, &ip) && ip.proto == protoTCP && len(ip.payload) > 0 && !adopted.Load() {
				if reset, ok := r.Adopt(p); ok {
					adopted.Store(true)
					resets.Add(1)
					server.Inject(reset)
					continue
				}
			}
			if r.TakeFlow(p) {
				continue
			}
			server.Inject(p)
		}
	}()
	// server → device, unless it belongs to an adopted flow.
	go func() {
		for {
			p := server.ReadPacket(ctx)
			if p == nil {
				return
			}
			if r.OwnsReply(p) {
				continue
			}
			devStack.Inject(p)
		}
	}()
	// The terminator's segments → device.
	go func() {
		for {
			p, err := r.Next(ctx)
			if err != nil {
				return
			}
			devStack.Inject(p)
		}
	}()

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return gonet.DialContextTCP(ctx, devStack.Stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(collector.As4()), Port: 80}, ipv4.ProtocolNumber)
	}}, Timeout: 5 * time.Second}
	body := bytes.Repeat([]byte("event=1&"), 4000) // 32 KB: many segments
	resp, err := client.Post("http://collector.example/v1/events", "application/x-www-form-urlencoded", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("the SDK saw an error: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 204 || len(got) != 0 || !resp.Close {
		t.Fatalf("response %d %q %v", resp.StatusCode, got, resp.Header)
	}
	if !adopted.Load() || resets.Load() != 1 || r.Stats().Adopted != 1 {
		t.Fatalf("not adopted: %+v", r.Stats())
	}
	time.Sleep(200 * time.Millisecond)
	if n := serverGotBody.Load(); n == int64(len(body)) {
		t.Fatal("the server received the whole upload")
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.adoptedFlows.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if r.adoptedFlows.Load() != 0 {
		t.Error("the adopted connection was never closed")
	}
}

// FuzzHTTPDiscard: any request bytes, in any split, end in more, done or bad without a panic, and the split never
// changes the outcome.
func FuzzHTTPDiscard(f *testing.F) {
	f.Add([]byte("POST /c HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"), uint8(7))
	f.Add([]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		var whole, parts httpDiscard
		a := whole.feed(data)
		b := discardMore
		cut := min(int(split), len(data))
		if b = parts.feed(data[:cut]); b == discardMore {
			b = parts.feed(data[cut:])
		}
		if a != b && !(a == discardBad || b == discardBad) {
			t.Fatalf("whole %d, split at %d %d", a, cut, b)
		}
	})
}
