package cuventransport

import (
	"context"
	"sync"
	"time"
)

// UDP-TERM loss repair on one terminated flow (NEG ufec; udpterm_fec.go has the codec and the gate): a UDPTermWrap
// over the flow's datagram path. Context 0 is the flow's UDP payloads, as without the wrap; FEC envelopes ride the
// sender's own context IDs (RFC 9298 §4: the client's even, the relay's odd):
//
//	client: 2 SeqData, 4 Repair      relay: 1 SeqData, 3 Repair
//
// The client wraps a flow only when its carrier granted ufec, and then sends a hello (an empty context-2 datagram)
// at most every udpFECHelloEvery for udpFECHelloFor, since it may be lost or ride a capsule before the relay's 200.
// The relay wraps every flow while it offers ufec, takes FEC envelopes at once, and sends through FEC only after the
// client's hello or first envelope: a client without the grant never sees anything but context 0.

const (
	udpFECClientData, udpFECClientRepair = 2, 4
	udpFECRelayData, udpFECRelayRepair   = 1, 3
	udpFECHelloEvery                     = 250 * time.Millisecond
	udpFECHelloFor                       = 10 * time.Second
)

// UDPTermFECRelayCounters and UDPTermFECClientCounters sum the relay's and the client's flows.
var UDPTermFECRelayCounters, UDPTermFECClientCounters UDPTermFECCounters

// udpTermFECSlots bounds the relay's flows holding codec memory at once (as Rome's romeFECSlots).
var udpTermFECSlots = NewFECSlots(1024)

// UDPTermFECRelayWrap is the relay's UDPTermWrap while it offers ufec.
func UDPTermFECRelayWrap(flow UDPTermFlowIO) UDPTermFlowIO {
	return newUDPTermFECFlow(flow, true, udpTermFECSlots, &UDPTermFECRelayCounters)
}

// UDPTermFECClientWrap is the client's wrap for a flow whose carrier granted ufec.
func UDPTermFECClientWrap(flow UDPTermFlowIO) UDPTermFlowIO {
	return newUDPTermFECFlow(flow, false, nil, &UDPTermFECClientCounters)
}

// udpTermFECFlow is the wrap. Send is safe for concurrent use; Receive has one caller (the flow's read loop).
type udpTermFECFlow struct {
	inner    UDPTermFlowIO
	path     UDPTermFlowPath
	relay    bool
	fec      *UDPTermFEC
	start    time.Time
	ownData  uint64
	ownRep   uint64
	peerData uint64
	peerRep  uint64

	helloMu   sync.Mutex
	lastHello time.Time

	ready     [][]byte // payloads FEC yielded, waiting for Receive
	closeOnce sync.Once
}

func newUDPTermFECFlow(inner UDPTermFlowIO, relay bool, limiter FECLimiter, counters *UDPTermFECCounters) UDPTermFlowIO {
	path, ok := inner.(UDPTermFlowPath)
	if !ok {
		return inner // no path state: no gate, no room; plain
	}
	f := &udpTermFECFlow{inner: inner, path: path, relay: relay, start: time.Now()}
	if relay {
		f.ownData, f.ownRep, f.peerData, f.peerRep = udpFECRelayData, udpFECRelayRepair, udpFECClientData, udpFECClientRepair
	} else {
		f.ownData, f.ownRep, f.peerData, f.peerRep = udpFECClientData, udpFECClientRepair, udpFECRelayData, udpFECRelayRepair
	}
	f.fec = NewUDPTermFEC(udpFECFlowPort{f}, limiter, counters)
	if !relay {
		f.fec.Accept() // the carrier granted ufec
	}
	return f
}

// Send sends a context-0 payload through FEC while the gate is on, plainly otherwise; other contexts pass through.
func (f *udpTermFECFlow) Send(contextID uint64, payload []byte) error {
	if contextID != 0 {
		return f.inner.Send(contextID, payload)
	}
	if !f.relay {
		f.hello()
	}
	if f.fec.Send(0, payload) {
		return nil
	}
	return f.inner.Send(0, payload)
}

func (f *udpTermFECFlow) hello() {
	now := time.Now()
	if now.Sub(f.start) > udpFECHelloFor {
		return
	}
	f.helloMu.Lock()
	due := now.Sub(f.lastHello) >= udpFECHelloEvery
	if due {
		f.lastHello = now
	}
	f.helloMu.Unlock()
	if due {
		_ = f.inner.Send(udpFECClientData, nil)
	}
}

// Receive returns the next context-0 payload: plain ones, and those FEC envelopes yield (recovered ones included).
func (f *udpTermFECFlow) Receive(ctx context.Context) (uint64, []byte, error) {
	for {
		if len(f.ready) > 0 {
			p := f.ready[0]
			f.ready[0] = nil
			f.ready = f.ready[1:]
			return 0, p, nil
		}
		id, payload, err := f.inner.Receive(ctx)
		if err != nil {
			f.closeOnce.Do(f.fec.Close)
			return 0, nil, err
		}
		var kind Kind
		switch id {
		case 0:
			return 0, payload, nil
		case f.peerData:
			kind = SeqData
		case f.peerRep:
			kind = Repair
		default:
			continue // not ours (RFC 9298: unknown context IDs are dropped)
		}
		if f.relay {
			f.fec.Accept() // the client's hello or first envelope: it has the grant
		}
		if len(payload) == 0 {
			continue // a hello
		}
		f.fec.Receive(kind, payload, func(_ uint64, p []byte) { f.ready = append(f.ready, p) })
	}
}

// DatagramRoom, RTT and Packets pass the path through (a wrap over a wrap keeps its state).
func (f *udpTermFECFlow) DatagramRoom() int                   { return f.path.DatagramRoom() }
func (f *udpTermFECFlow) RTT() (time.Duration, time.Duration) { return f.path.RTT() }
func (f *udpTermFECFlow) Packets() (uint64, uint64)           { return f.path.Packets() }

// udpFECFlowPort is the flow as its UDPTermFEC sees it.
type udpFECFlowPort struct{ f *udpTermFECFlow }

func (p udpFECFlowPort) SendFEC(kind Kind, body []byte) error {
	id := p.f.ownData
	if kind == Repair {
		id = p.f.ownRep
	}
	if err := p.f.inner.Send(id, body); err != nil {
		return ErrFECRefused // the stream is going away: count it as a local drop
	}
	return nil
}

func (p udpFECFlowPort) BodyRoom() int                       { return p.f.path.DatagramRoom() } // context IDs 1–4: 1 B, as 0
func (p udpFECFlowPort) RTT() (time.Duration, time.Duration) { return p.f.path.RTT() }
func (p udpFECFlowPort) Packets() (uint64, uint64)           { return p.f.path.Packets() }
