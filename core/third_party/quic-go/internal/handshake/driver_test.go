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

// Cuven: no driver, client or server, ever enables 0-RTT.
func TestDriverRefusesEarlyData(t *testing.T) {
	for _, tc := range []struct {
		ev   tls.QUICEvent
		want error
	}{
		{tls.QUICEvent{Kind: tls.QUICSetReadSecret, Level: tls.QUICEncryptionLevelEarly}, errDriverEarlyData},
		{tls.QUICEvent{Kind: tls.QUICSetWriteSecret, Level: tls.QUICEncryptionLevelEarly}, errDriverEarlyData},
		{tls.QUICEvent{Kind: tls.QUICResumeSession}, errDriverSession},
		{tls.QUICEvent{Kind: tls.QUICStoreSession}, errDriverSession},
		{tls.QUICEvent{Kind: tls.QUICSetReadSecret, Level: tls.QUICEncryptionLevelHandshake}, nil},
	} {
		for _, d := range []interface{ NextEvent() tls.QUICEvent }{
			serverDriverConn{&eventDriver{events: []tls.QUICEvent{tc.ev}}},
			driverConn{&eventDriver{events: []tls.QUICEvent{tc.ev}}},
		} {
			ev := d.NextEvent()
			if tc.want == nil {
				if ev.Kind != tc.ev.Kind {
					t.Fatalf("%T %v: got %v", d, tc.ev, ev)
				}
				continue
			}
			if ev.Kind != tls.QUICErrorEvent || !errors.Is(ev.Err, tc.want) {
				t.Fatalf("%T %v: got %v", d, tc.ev, ev)
			}
		}
	}
}
