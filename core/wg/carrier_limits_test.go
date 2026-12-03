package wg

import (
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// payloadCarrier is a fake HTTPS/3 carrier that reports quic-go's current maximum DATAGRAM payload.
type payloadCarrier struct {
	*failoverCarrier
	payload int
}

func (c *payloadCarrier) maxDatagramPayload() int { return c.payload }

func TestCarrierLimits(t *testing.T) {
	endpoint := netip.MustParseAddrPort("127.0.0.1:443")
	m := newCarrierManager(endpoint.String(), []netip.AddrPort{endpoint}, netpath.Hint{}, NewSessionCaches(), throttleHealth())
	if got := m.carrierLimits(time.Now()); got.OK {
		t.Fatalf("no carrier: %+v", got)
	}
	quic := &payloadCarrier{failoverCarrier: newFailoverCarrier(t, CarrierHTTPS3, cuventransport.RelayFeatures{}), payload: 1250}
	m.install(&activeCarrier{conn: quic, codec: quic.codec}, swapTrial)
	at := time.Now()
	if got := m.carrierLimits(at.Add(10 * time.Second)); !got.OK || got.Carrier != CarrierHTTPS3 || got.Up != 1250 ||
		got.Down != 1250 || got.Age < 10*time.Second || got.Age > 11*time.Second {
		t.Fatalf("HTTPS/3: %+v", got)
	}
	// A carrier without the accessor, or another kind, reports no limit; its age restarts.
	tcp := newFailoverCarrier(t, CarrierTCP, cuventransport.RelayFeatures{})
	tcpPayload := &payloadCarrier{failoverCarrier: newFailoverCarrier(t, CarrierTCP, cuventransport.RelayFeatures{}), payload: 1250}
	m.install(&activeCarrier{conn: tcpPayload, codec: tcpPayload.codec}, swapTrial)
	if got := m.carrierLimits(time.Now()); got.Up != 0 || got.Down != 0 {
		t.Fatalf("a TCP carrier reported a datagram payload: %+v", got)
	}
	m.install(&activeCarrier{conn: tcp, codec: tcp.codec}, swapTrial)
	if got := m.carrierLimits(time.Now()); !got.OK || got.Carrier != CarrierTCP || got.Up != 0 || got.Down != 0 || got.Age > time.Second {
		t.Fatalf("TCP: %+v", got)
	}
	if got := (&Tunnel{}).CarrierLimits(); got.OK {
		t.Fatalf("a tunnel without a manager: %+v", got)
	}
}
