package handshake

import (
	"crypto/tls"
	"errors"
	"testing"
)

// eventDriver replays a fixed list of events.
type eventDriver struct {
	failedDriver
	events []tls.QUICEvent
}

func (d *eventDriver) NextEvent() tls.QUICEvent {
	if len(d.events) == 0 {
		return tls.QUICEvent{Kind: tls.QUICNoEvent}
	}
	ev := d.events[0]
	d.events = d.events[1:]
	return ev
}

func (*eventDriver) SendSessionTicket(bool, [][]byte) error { return nil }

// Cuven: a server driver never enables 0-RTT, whatever it accepted.
func TestServerDriverRefusesEarlyData(t *testing.T) {
	for _, tc := range []struct {
		ev   tls.QUICEvent
		want error
	}{
		{tls.QUICEvent{Kind: tls.QUICSetReadSecret, Level: tls.QUICEncryptionLevelEarly}, errDriverEarlyData},
		{tls.QUICEvent{Kind: tls.QUICResumeSession}, errDriverSession},
		{tls.QUICEvent{Kind: tls.QUICStoreSession}, errDriverSession},
		{tls.QUICEvent{Kind: tls.QUICSetReadSecret, Level: tls.QUICEncryptionLevelHandshake}, nil},
	} {
		d := serverDriverConn{&eventDriver{events: []tls.QUICEvent{tc.ev}}}
		ev := d.NextEvent()
		if tc.want == nil {
			if ev.Kind != tc.ev.Kind {
				t.Fatalf("%v: got %v", tc.ev, ev)
			}
			continue
		}
		if ev.Kind != tls.QUICErrorEvent || !errors.Is(ev.Err, tc.want) {
			t.Fatalf("%v: got %v", tc.ev, ev)
		}
	}
}
