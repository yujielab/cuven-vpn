package cuventransport

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// rome-cpu: with readahead-relay (quic-go patch 44) a flow's upload of many small DATA frames reaches the destination
// byte-exact, on a plain flow (pipeH3) and a resumable one (serveResumableFlow), and so does the echo back; with
// inline-relay (patch 51) too, and to a destination that reads slowly, so that the relay's writes to it find its
// socket full.
func TestRomeReadAheadUpload(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for _, set := range []string{"", "readahead-relay", "readahead-relay,inline-relay", "readahead-relay,inline-relay,slow"} {
		exp.Set(set)
		u := newRomeUserKey(t)
		f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5e9}, u.line(""))
		tcpEcho := echoTCP(t)
		if strings.HasSuffix(set, ",slow") {
			tcpEcho = slowEchoTCP(t)
		}
		c := f.dialQ(t)
		_, _, auth, _, _ := openSessionQ(t, c, u)
		for _, resumable := range []bool{false, true} {
			r := rand.New(rand.NewPCG(3, 4))
			want := make([]byte, 1<<20)
			if strings.HasSuffix(set, ",slow") {
				want = make([]byte, 8<<20) // more than the relay's socket buffers toward the destination hold
			}
			for i := range want {
				want[i] = byte(r.Uint32())
			}
			req := flowRequest(tcpEcho, auth)
			if resumable {
				req.Header.Set(rome.HeaderFlow, "11")
			}
			flow, rsp := c.request(t, req)
			if rsp.StatusCode != http.StatusOK {
				t.Fatalf("%q resumable=%v: flow %d", set, resumable, rsp.StatusCode)
			}
			got := make(chan []byte, 1)
			go func() { b, _ := io.ReadAll(flow); got <- b }()
			for b := want; len(b) > 0; { // one DATA frame per write, 0 to 1500 bytes
				n := min(len(b), r.IntN(1501))
				if _, err := flow.Write(b[:n]); err != nil {
					t.Fatal(err)
				}
				b = b[n:]
			}
			if err := flow.Close(); err != nil {
				t.Fatal(err)
			}
			if b := <-got; !bytes.Equal(b, want) {
				t.Fatalf("%q resumable=%v: %d bytes back, differing from the %d sent", set, resumable, len(b), len(want))
			}
		}
	}
}

// slowEchoTCP echoes as echoTCP does, through a 64 KiB receive buffer, after reading nothing for its first 500 ms.
func slowEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*net.TCPConn).SetReadBuffer(64 << 10)
			go func() {
				defer c.Close()
				time.Sleep(500 * time.Millisecond)
				buf := make([]byte, 16<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						_ = c.(*net.TCPConn).CloseWrite()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}
