package wg

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// R18 robustness, a PROPOSAL behind a switch (default off): reliable carriage on the HTTPS/3 carrier
// (cuventransport/reliable_carriage.go has the design). With it on, a carrier connection made afterwards sends its
// data envelopes as DATAGRAM capsules on the CONNECT-UDP request stream, under the loss-tolerant upload controller,
// so QUIC recovers carrier loss and the inner TCP sees delay instead of loss. It is the loss robustness that fits
// 高安全模式: the relay still carries only WireGuard ciphertext.

const (
	reliableOff int32 = iota
	reliableOn
	// reliableForce is the lab form: the upload goes as capsules whatever the relay granted (any relay reads
	// capsules), for a relay run with -reliable-carriage=all.
	reliableForce
	// reliableOrdered is the second arm (cuventransport/fec_order.go): LOSSY-1 loss repair with ordered release
	// and persistent resends on DATAGRAMs, asked with NEG ord and fec, under the loss-tolerant upload controller.
	reliableOrdered
)

// SetOrderedRepair is the process-wide switch of the second arm (lab and proposal; never set by the app today).
func SetOrderedRepair(on bool) {
	if on {
		reliableCarriage.Store(reliableOrdered)
	} else {
		reliableCarriage.Store(reliableOff)
	}
}

// labLossTolerantUplink is a lab control arm: the loss-tolerant upload controller alone, on every HTTPS/3 carrier.
var labLossTolerantUplink atomic.Bool

// LabLossTolerantUplink is the lab switch (labLossTolerantUplink). Never set by the app.
func LabLossTolerantUplink(on bool) { labLossTolerantUplink.Store(on) }

// labReliableNewReno is a lab arm (solomon-loss2): reliable carriage under the connection's own controller (NewReno
// in 高安全, DESIGN17 E4) instead of the loss-tolerant one. Never set by the app.
var labReliableNewReno atomic.Bool

// LabReliableNewReno is the lab switch (labReliableNewReno); the relay's half is
// cuventransport.SetReliableKeepController.
func LabReliableNewReno(on bool) { labReliableNewReno.Store(on) }

// LabForceReliableCarriage is the lab switch (reliableForce). Never set by the app.
func LabForceReliableCarriage() { reliableCarriage.Store(reliableForce) }

var reliableCarriage atomic.Int32

// SetReliableCarriage is the process-wide switch (lab and proposal; never set by the app today).
func SetReliableCarriage(on bool) {
	if on {
		reliableCarriage.Store(reliableOn)
	} else {
		reliableCarriage.Store(reliableOff)
	}
}

func (s *https3Carrier) reliableBacklog() int {
	stats := s.conn.ConnectionStats()
	return cuventransport.ReliableBacklog(stats.CongestionWindow, stats.SmoothedRTT)
}

// fecQueueSize is the capacity of a tunnel's queue of messages its FEC sessions hand to receive.
func fecQueueSize() int {
	if reliableCarriage.Load() == reliableOrdered {
		return fecRecoveredOrdered
	}
	return fecRecovered
}

// reliableWriter is a carrier that can send a Data envelope on its reliable request stream (the HTTPS/3 carrier
// with rc granted).
type reliableWriter interface {
	// writeReliable queues envelope for the stream and reports true, or reports false when the carrier is not in
	// reliable carriage (the caller then writes it as usual).
	writeReliable(envelope []byte, tag sendq.Tag) bool
}

// rcUnpadded is the client's half of R21 loss-8 (cuventransport/reliable_unpadded.go): a Data envelope bound for a
// backlogged reliable stream is sealed without padding. Built in; "rc-unpadded" in CUVEN_LAB_OFF turns it off.
var rcUnpadded atomic.Bool

// streamBacklogged reports whether a Data envelope sealed now rides a backlogged reliable stream: the carrier is in
// reliable carriage and its request stream has a packet or more unsent.
func (s *https3Carrier) streamBacklogged() bool {
	return s.reliable && s.stream != nil && s.ctx.Err() == nil && cuventransport.StreamBacklogged(s.stream, s.maxEnvelope())
}

func (s *https3Carrier) writeReliable(envelope []byte, tag sendq.Tag) bool {
	if !s.reliable || s.ctx.Err() != nil || len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return false
	}
	s.queue.PushDataTagBits(envelope, tagStream, tag) // Dropped when full (a flow start only past sendq.PrioLimit).
	return true
}
