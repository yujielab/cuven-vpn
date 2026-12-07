package wg

import (
	"runtime"
	"slices"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/cpu"

	"github.com/yujielab/cuven-vpn/core/chrometls"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// ENVELOPE-V4 on the client (Config.EnvelopeV4, NEG ev4 and e4c; docs/roadmap/ENVELOPE-V4.md).

// hasHardwareAES reports whether AES-256-GCM runs in hardware here; without it the client asks for ChaCha20-Poly1305
// (e4c), once, with the ev4 ask. Tests replace it.
var hasHardwareAES = cpuHasAES

func cpuHasAES() bool {
	switch runtime.GOARCH {
	case "amd64", "386":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	case "s390x":
		return cpu.S390X.HasAES && cpu.S390X.HasAESGCM
	}
	return false
}

// sessionCodecV4 is the version 4 codec of one CONNECT-UDP request when the relay granted ev4 (with e4c's AEAD), or
// nil when it did not.
func sessionCodecV4(relayKey []byte, state quic.ConnectionState, stream quic.StreamID,
	features cuventransport.RelayFeatures) (*cuventransport.Codec, error) {
	if !features.Granted(cuventransport.NegEV4) {
		return nil, nil
	}
	session := cuventransport.TLSSessionFromQUIC(state)
	return cuventransport.NewHTTPS3CodecV4Session(relayKey, session, uint64(stream), features.Granted(cuventransport.NegE4C))
}

// ledgerWire is the wire length the 混淆 ledger books for an envelope of ac's codec: it subtracts the v3 overhead,
// so a version 4 envelope is restated with that overhead to keep its padding exact.
func ledgerWire(ac *activeCarrier, wire int, padded bool) int {
	if !padded {
		return wire
	}
	return wire - ac.codec.Overhead() + coverOverhead
}

// envelopeV4 replaces the TCP carrier's v3 codec with its request's version 4 codec when the relay granted ev4; the
// request flight (the coalesced initiation) went under the v3 key, which the relay accepts for it.
func (c *tcpCarrier) envelopeV4(codec *cuventransport.Codec) (*cuventransport.Codec, error) {
	features := c.features.Load()
	if features == nil || !features.Granted(cuventransport.NegEV4) {
		return codec, nil
	}
	v4, err := cuventransport.NewHTTPS2CodecV4(c.opts.relayKey, chrometls.Session(c.tls), c.bearer,
		&cuventransport.V4Requests{}, features.Granted(cuventransport.NegE4C))
	if err != nil {
		return nil, &tcpStageError{stage: "session key", err: err}
	}
	return v4.WithSizePolicy(c.opts.policy), nil
}

// EnvelopeV4Desyncs returns how many carriers this tunnel closed because their version 4 envelopes stopped opening
// (ENVELOPE-V4 §4.3), each followed by a reconnect on a fresh key.
func (t *Tunnel) EnvelopeV4Desyncs() uint64 {
	if t == nil || t.mgr == nil {
		return 0
	}
	return t.mgr.v4Desyncs.Load()
}

// processEV4 is the process's memory of relays that granted ev4 on some carrier, known by key and address as the
// grant memory knows them: such a relay is ENVELOPE-V4-aware and accepts the TCP carrier's r-form bearer.
var processEV4 = newGrantMemory()

// noteEV4 records what an authorized carrier learned of relay: known when it granted ev4; forgotten when the carrier
// asked ev4 and the relay's negotiation header left it out (R3: a relay rolled back to a build without ENVELOPE-V4,
// or no longer offering it, must not keep getting the r-form). A response without the header changes nothing.
func noteEV4(relay string, f cuventransport.RelayFeatures, asked bool) {
	if !f.Granted(cuventransport.NegEV4) {
		if asked && f.Present && f.X.Present {
			forgetEV4(relay)
		}
		return
	}
	g := processEV4
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, known := g.granted[relay]; !known {
		if len(g.order) >= maxCoalescingRelays {
			delete(g.granted, g.order[0])
			g.order = g.order[1:]
		}
		g.order = append(g.order, relay)
	}
	g.granted[relay] = true
}

// forgetEV4 drops relay from processEV4: its next TCP carrier asks no ev4 and sends the v3 bearer.
func forgetEV4(relay string) {
	g := processEV4
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, known := g.granted[relay]; !known {
		return
	}
	delete(g.granted, relay)
	g.order = slices.DeleteFunc(g.order, func(r string) bool { return r == relay })
}

// askedEV4 reports whether pending's request asks ev4.
func askedEV4(pending pendingCarrier) bool {
	switch p := pending.(type) {
	case *https3Pending:
		return p.opts.client.Bits.Has(cuventransport.NegEV4)
	case tcpPending:
		return p.carrier.opts.client.Bits.Has(cuventransport.NegEV4)
	}
	return false
}

// tcpFeatures is what the TCP carrier asks relay for: client without ev4 and e4c unless relay is known to have
// granted ev4 (processEV4). Asking ev4 on TCP means sending the r-form bearer, which a relay from before
// ENVELOPE-V4 (every v0.2.0) does not know: it answers the decoy's 404, so the r-form never goes on first contact
// with an unknown relay (the release interop smoke). No retry after a 404 either: a second request after a decoy
// answer is a probeable pattern.
func tcpFeatures(client cuventransport.ClientFeatures, relay string) cuventransport.ClientFeatures {
	if !client.Bits.Has(cuventransport.NegEV4) {
		return client
	}
	processEV4.mu.Lock()
	known := processEV4.granted[relay]
	processEV4.mu.Unlock()
	if !known {
		client.Bits &^= cuventransport.NegSetOf(cuventransport.NegEV4, cuventransport.NegE4C)
	}
	return client
}

// envelopeV4Default (Solomon push, owner 2026-12-07): every HTTPS/3 client asks ev4 unless switched off, as if
// Config.EnvelopeV4 were set. The TCP carrier still asks it only toward a relay known to grant it (tcpFeatures).
var envelopeV4Default = func() *atomic.Bool { var b atomic.Bool; b.Store(true); return &b }()

// SetEnvelopeV4Default switches the default ev4 ask (on unless set false); Config.EnvelopeV4 still asks it.
func SetEnvelopeV4Default(on bool) { envelopeV4Default.Store(on) }
