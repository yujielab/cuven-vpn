package cuventransport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"golang.org/x/net/http2"
)

// The relay stops at once although a Rome session holds a finished flow for its last acknowledgement (hs's report:
// the test relay did not stop within 5 s; a production SIGTERM would have waited out the linger or the grace).
func TestRomeRelayStopsWithHeldFlows(t *testing.T) {
	u := newRomeUserKey(t)
	users := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(users, []byte(u.line("")), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := NewRomeServer(RomeOptions{UsersFile: users, AllowPrivate: true, ResumeGrace: time.Minute,
		finishLinger: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f := &romeFixture{cert: newTestCertificate(t), server: server}
	udp := localSocket(t)
	f.udp = udp.LocalAddr().(*net.UDPAddr)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPSRelay(ctx, udp, nil, f.cert.server, nil, RelayConfig{Upstream: socketAddr(localSocket(t))},
			HTTPS3Options{Rome: server})
	}()
	c := f.dialQ(t)
	_, _, auth, _, _ := openSessionQ(t, c, u)
	req := flowRequest(helloSource(t), auth)
	req.Header.Set(rome.HeaderFlow, "1")
	flow, rsp := c.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	if _, err := io.ReadAll(flow); err != nil {
		t.Fatal(err)
	}
	_ = flow.Close() // finished both ways, never acknowledged: held for a minute
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay did not stop while a Rome session held a finished flow")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the relay took %v to stop", took)
	}
}

// hs's case on carrier T: a session in resume grace whose connection died without its session stream ending, holding
// a finished flow; the relay still stops at once.
func TestRomeRelayStopsWithHeldFlowsT(t *testing.T) {
	u := newRomeUserKey(t)
	users := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(users, []byte(u.line("")), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := NewRomeServer(RomeOptions{UsersFile: users, AllowPrivate: true, ResumeGrace: time.Minute,
		finishLinger: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f := &romeFixture{cert: newTestCertificate(t), server: server}
	udp := localSocket(t)
	f.udp = udp.LocalAddr().(*net.UDPAddr)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.tcp = tcp.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPSRelay(ctx, udp, tcp, f.cert.server, f.cert.server,
			RelayConfig{Upstream: socketAddr(localSocket(t))}, HTTPS3Options{Rome: server})
	}()
	config := f.cert.client("h2")
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	conn, err := tls.Dial("tcp", f.tcp, config)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	auth := keyValue(t, conn.ConnectionState(), u)
	sessionBody, sessionWriter := io.Pipe()
	defer sessionWriter.Close()
	req := flowRequest("relay.test:443", auth)
	req.Header.Set(rome.HeaderSession, "?1")
	req.Body = sessionBody
	if rsp, err := cc.RoundTrip(req); err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("session %v %v", rsp, err)
	}
	flowBody, flowWriter := io.Pipe()
	flow := flowRequest(helloSource(t), auth)
	flow.Header.Set(rome.HeaderFlow, "1")
	flow.Body = flowBody
	frsp, err := cc.RoundTrip(flow)
	if err != nil || frsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %v %v", frsp, err)
	}
	if _, err := io.ReadAll(frsp.Body); err != nil {
		t.Fatal(err)
	}
	_ = flowWriter.Close() // finished both ways, never acknowledged
	time.Sleep(100 * time.Millisecond)
	_ = conn.NetConn().Close() // the connection dies; the session stream never ended
	time.Sleep(200 * time.Millisecond)
	if server.Sessions() != 1 {
		t.Fatalf("%d sessions in grace, want 1", server.Sessions())
	}
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay did not stop while a carrier T session was in grace")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the relay took %v to stop", took)
	}
}
