package quiet

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	gvlog "gvisor.dev/gvisor/pkg/log"
)

func TestSilence(t *testing.T) {
	var std, gvisor bytes.Buffer
	log.SetOutput(&std)
	gvlog.SetTarget(gvlog.GoogleEmitter{Writer: &gvlog.Writer{Next: &gvisor}})
	t.Cleanup(Silence)
	if Silent() {
		t.Fatal("Silent before Silence")
	}

	Silence()
	if log.Writer() != io.Discard || !Silent() {
		t.Fatal("not silent after Silence")
	}
	log.Printf("address %s", "192.0.2.1")
	gvlog.Warningf("tcp.Endpoint.handleListenSegment() failed for packet [src=%s]", "192.0.2.1")
	if std.Len() != 0 || gvisor.Len() != 0 {
		t.Fatalf("written after Silence: %q, %q", std.String(), gvisor.String())
	}

	// Something points the standard logger elsewhere again: the next entry silences it again.
	log.SetOutput(&std)
	if Silent() {
		t.Fatal("Silent with the standard logger writing")
	}
	Silence()
	log.Printf("again")
	if std.Len() != 0 || !Silent() {
		t.Fatalf("not silenced again: %q", std.String())
	}
}

// fakeConn is a packet connection without SetReadBuffer: quic-go warns about it once per process, through the
// standard logger (internal/udp), which is the fork's message the subprocess test watches for.
type fakeConn struct {
	once   sync.Once
	closed chan struct{}
}

func (c *fakeConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *fakeConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *fakeConn) Close() error                              { c.once.Do(func() { close(c.closed) }); return nil }
func (c *fakeConn) LocalAddr() net.Addr                       { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *fakeConn) SetDeadline(time.Time) error               { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error           { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error          { return nil }

const childMode = "CUVEN_QUIET_TEST_CHILD"

// TestForkSilence runs a quic-go transport over a connection that makes the fork warn, in a child process (the
// warning is printed once per process): with the standard logger on stderr, the warning appears unless
// quic.SilenceLogs ran first (patch 17).
func TestForkSilence(t *testing.T) {
	if mode := os.Getenv(childMode); mode != "" {
		log.SetOutput(os.Stderr)
		if mode == "silenced" {
			quic.SilenceLogs()
		}
		conn := &fakeConn{closed: make(chan struct{})}
		tr := &quic.Transport{Conn: conn}
		listener, err := tr.Listen(&tls.Config{MinVersion: tls.VersionTLS13}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = listener.Close()
		_ = conn.Close() // the transport does not close a connection it did not create
		_ = tr.Close()
		return
	}
	for _, mode := range []string{"plain", "silenced"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestForkSilence$", "-test.count=1", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), childMode+"="+mode)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s child: %v; stderr %q", mode, err, stderr.String())
		}
		warned := strings.Contains(stderr.String(), "UDP-Buffer-Sizes")
		if warned != (mode == "plain") {
			t.Fatalf("%s child: warned %v; stderr %q", mode, warned, stderr.String())
		}
	}
}
