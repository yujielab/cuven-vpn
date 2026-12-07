package cuventransport

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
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
