package cuventransport

import (
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// probe-heard: the connection of an admitted Rome session is armed for the reactive probe (quic-go patch 58), once;
// a visitor's connection, and one whose session request is refused, are not. probe-heard=off arms none.
func TestRomeProbeHeardArmsSessionsOnly(t *testing.T) {
	var mu sync.Mutex
	var armed []*quic.Conn
	saved := romeArmProbe
	romeArmProbe = func(conn *quic.Conn) {
		mu.Lock()
		armed = append(armed, conn)
		mu.Unlock()
		saved(conn)
	}
	t.Cleanup(func() { romeArmProbe = saved; exp.Set("") })
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(armed)
	}
	exp.Set("")
	if !exp.On(romeProbeHeardExp) {
		t.Fatal("probe-heard is not built in")
	}
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))

	// Visitors: the site, and a session request with a key the relay does not know.
	visitor := f.dialQ(t)
	_, rsp := visitor.request(t, &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: "/"}})
	_ = rsp.Body.Close()
	stranger := f.dialQ(t)
	other := newRomeUserKey(t)
	_, rsp = stranger.request(t, sessionRequest(keyValue(t, stranger.conn.ConnectionState().TLS, other)))
	_ = rsp.Body.Close()
	if n := count(); n != 0 {
		t.Fatalf("%d connections armed by visitors", n)
	}

	// A user's session.
	c := f.dialQ(t)
	openSessionQ(t, c, u)
	if n := count(); n != 1 {
		t.Fatalf("%d connections armed after one session was admitted, want 1", n)
	}

	exp.Set("probe-heard=off")
	c2 := f.dialQ(t)
	openSessionQ(t, c2, u)
	if n := count(); n != 1 {
		t.Fatalf("probe-heard=off: %d connections armed, want still 1", n)
	}
}
