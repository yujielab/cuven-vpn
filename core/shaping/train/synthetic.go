package train

import (
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/detmath"
)

// The synthetic traces below are simple generative models written for this
// tool. They are not recordings and are not calibrated against any real
// application or network. They exist so the pipeline can be exercised and the
// shipped demonstration model reproduced without anyone's captures.

const (
	// quicFullSize is the largest UDP payload of the synthetic QUIC-like
	// target: a 1500-byte IPv6 path, the same ceiling as Cuven envelopes.
	quicFullSize = 1452
	// quicPaddedInitial is the padded size of QUIC Initial packets.
	quicPaddedInitial = 1252

	// wgMTU is the tunnel MTU of the synthetic WireGuard workload.
	wgMTU = 1280
	// wgDataOverhead is the WireGuard transport header plus tag.
	wgDataOverhead = 32
	wgInitiation   = 148
	wgResponse     = 92
	wgKeepalive    = 32
	wgCookieReply  = 64
	wgRekey        = 120 * time.Second
	wgKeepaliveGap = 25 * time.Second
)

type builder struct {
	r   *rng
	out Trace
}

func (b *builder) emit(ms float64, dir cuventransport.Direction, size int, kind cuventransport.Kind) {
	b.out = append(b.out, Packet{Time: msDuration(ms), Dir: dir, Size: size, Kind: kind})
}

func msDuration(ms float64) time.Duration {
	return time.Duration(float64(ms * float64(time.Millisecond)))
}

func other(dir cuventransport.Direction) cuventransport.Direction { return 1 - dir }

// SyntheticQUICTarget returns a QUIC-like target trace of at least packets
// datagrams: HTTP/3-style page loads, video segments, occasional uploads and
// idle PINGs. Handshakes use 1252-byte padded Initial packets, bulk data uses
// 1452-byte packets, and acknowledgements are acknowledged every second
// packet.
//
// Its acknowledgement packets are deliberately 128 to 220 bytes and its PINGs
// 80 to 120 bytes, sizes a padded WireGuard acknowledgement or keepalive can
// reach. Real QUIC acknowledgements are often 40 to 60 bytes, below every
// Cuven envelope that carries WireGuard traffic (at least 79 bytes; 127 for an
// IPv4 TCP acknowledgement), and padding cannot shrink a datagram, so against
// real captures that difference remains visible whatever the policy.
func SyntheticQUICTarget(seed uint64, packets int) Trace {
	b := &builder{r: newRNG(seed, "synthetic-quic-target")}
	ms := 0.0
	for len(b.out) < packets {
		rtt := b.r.uniform(20, 120)
		var end float64
		switch p := b.r.unit(); {
		case p < 0.55:
			end = b.quicPageLoad(ms, rtt)
		case p < 0.80:
			end = b.quicVideo(ms, rtt)
		case p < 0.85:
			end = b.quicUpload(ms, rtt)
		default:
			b.emit(ms, Up, b.r.between(80, 120), cuventransport.Data)
			b.emit(ms+rtt, Down, b.r.between(80, 120), cuventransport.Data)
			end = ms + rtt
		}
		// Activities overlap partly, as tabs and background requests do.
		ms += float64(b.r.uniform(0.3, 1)*(end-ms)) + b.r.exponential(1500)
	}
	sortTrace(b.out)
	return b.out
}

func (b *builder) quicAck() int { return b.r.clipped(160, 22, 128, 220) }

// quicHandshake emits a 1-RTT handshake and returns when requests may start.
func (b *builder) quicHandshake(ms, rtt float64) float64 {
	b.emit(ms, Up, quicPaddedInitial, cuventransport.Data)
	t := ms + rtt
	b.emit(t, Down, quicPaddedInitial, cuventransport.Data)
	b.emit(t+0.2, Down, quicPaddedInitial, cuventransport.Data)
	b.emit(t+0.4, Down, b.r.between(300, 1100), cuventransport.Data)
	b.emit(t+1, Up, quicPaddedInitial, cuventransport.Data)
	b.emit(t+1.2, Up, b.quicAck(), cuventransport.Data)
	b.emit(t+rtt/2+1, Down, b.r.between(120, 260), cuventransport.Data)
	return t + 1.5
}

// quicBurst emits n data packets in dir, acknowledged every second packet,
// and returns the time of the last packet.
func (b *builder) quicBurst(ms, rtt float64, dir cuventransport.Direction, n int) float64 {
	t := ms
	for i := range n {
		size := quicFullSize
		if i == n-1 {
			size = b.r.between(80, quicFullSize)
		}
		b.emit(t, dir, size, cuventransport.Data)
		if i%2 == 1 || i == n-1 {
			b.emit(t+rtt/2+b.r.uniform(0, 2), other(dir), b.quicAck(), cuventransport.Data)
		}
		t += b.r.uniform(0.08, 0.5)
	}
	return t
}

// objectPackets returns a heavy-tailed number of packets for one response.
func (b *builder) objectPackets(limit int) int {
	return min(1+int(detmath.Exp(b.r.normal(1, 1.4))), limit)
}

func (b *builder) quicPageLoad(ms, rtt float64) float64 {
	t := b.quicHandshake(ms, rtt)
	end := t
	for range b.r.between(3, 25) {
		b.emit(t, Up, b.r.clipped(260, 90, 120, 700), cuventransport.Data)
		end = max(end, b.quicBurst(t+rtt, rtt, Down, b.objectPackets(400)))
		t += b.r.uniform(0, 30)
	}
	b.emit(end+rtt, Up, b.r.between(80, 120), cuventransport.Data) // CONNECTION_CLOSE.
	return end + rtt
}

func (b *builder) quicVideo(ms, rtt float64) float64 {
	t := b.quicHandshake(ms, rtt)
	for range b.r.between(3, 10) {
		b.emit(t, Up, b.r.clipped(260, 60, 150, 500), cuventransport.Data)
		b.quicBurst(t+rtt, rtt, Down, b.r.between(300, 1200))
		t += b.r.uniform(1500, 4000)
	}
	return t
}

func (b *builder) quicUpload(ms, rtt float64) float64 {
	t := b.quicHandshake(ms, rtt)
	b.emit(t, Up, b.r.clipped(300, 80, 150, 700), cuventransport.Data)
	end := b.quicBurst(t+0.5, rtt, Up, b.r.between(40, 400))
	b.emit(end+rtt, Down, b.r.between(120, 400), cuventransport.Data)
	return end + rtt
}

// wgData returns the WireGuard transport message length for an inner IP
// packet: WireGuard pads the packet to a multiple of 16 bytes, at most to the
// MTU, and adds a 16-byte header and a 16-byte tag.
func wgData(inner int) int {
	padded := min((inner+15)&^15, wgMTU)
	return wgDataOverhead + padded
}

// SyntheticWireGuardWorkload returns at least packets Cuven payloads of a
// WireGuard tunnel (MTU 1280) carrying web browsing over TCP and QUIC, video,
// messaging and occasional uploads, with WireGuard handshakes every two
// minutes of activity, keepalives after 25 idle seconds, and Cuven probes
// every 15 to 35 seconds. It leaves out the keep-alive probes a plain UDP
// tunnel sends 5 to 10 seconds after the last envelope it received: this
// busy workload almost never goes that long without one (seed 1 with 120,000
// packets, the shipped model's workload, has two such gaps).
func SyntheticWireGuardWorkload(seed uint64, packets int) Trace {
	b := &builder{r: newRNG(seed, "synthetic-wireguard-workload")}
	ms := 0.0
	handshake := -1e18
	for len(b.out) < packets {
		rtt := b.r.uniform(20, 120)
		if ms-handshake >= float64(wgRekey/time.Millisecond) {
			b.emit(ms, Up, wgInitiation, cuventransport.Data)
			b.emit(ms+rtt, Down, wgResponse, cuventransport.Data)
			handshake = ms
			ms += rtt
		}
		var end float64
		switch p := b.r.unit(); {
		case p < 0.50:
			end = b.wgPageLoad(ms, rtt)
		case p < 0.70:
			end = b.wgVideo(ms, rtt)
		case p < 0.75:
			end = b.wgUpload(ms, rtt)
		default:
			end = b.wgMessaging(ms, rtt)
		}
		ms += float64(b.r.uniform(0.3, 1)*(end-ms)) + b.r.exponential(1500)
	}
	sortTrace(b.out)
	b.addProbes()
	b.addKeepalives()
	sortTrace(b.out)
	return b.out
}

// tcpFlow describes the inner packet sizes of one TCP connection.
type tcpFlow struct {
	handshake int // SYN and SYN-ACK.
	ack       int // Pure ACK.
}

func (b *builder) newTCPFlow() tcpFlow {
	switch p := b.r.unit(); {
	case p < 0.4: // IPv6 with timestamps.
		return tcpFlow{handshake: 80, ack: 72}
	case p < 0.8: // IPv4 with timestamps.
		return tcpFlow{handshake: 60, ack: 52}
	default: // IPv4 without timestamps.
		return tcpFlow{handshake: 52, ack: 40}
	}
}

// wgBurst emits n inner packets of up to the MTU in dir with an inner
// acknowledgement of ackInner bytes every second packet.
func (b *builder) wgBurst(ms, rtt float64, dir cuventransport.Direction, n, ackInner int) float64 {
	t := ms
	for i := range n {
		inner := wgMTU
		if i == n-1 {
			inner = b.r.between(60, wgMTU)
		}
		b.emit(t, dir, wgData(inner), cuventransport.Data)
		if i%2 == 1 || i == n-1 {
			b.emit(t+rtt/2+b.r.uniform(0, 2), other(dir), wgData(ackInner), cuventransport.Data)
		}
		t += b.r.uniform(0.08, 0.5)
	}
	return t
}

func (b *builder) wgDNS(ms, rtt float64) float64 {
	for range b.r.between(1, 4) {
		b.emit(ms, Up, wgData(b.r.between(60, 100)), cuventransport.Data)
		b.emit(ms+rtt, Down, wgData(b.r.between(90, 350)), cuventransport.Data)
		ms += b.r.uniform(0, 5)
	}
	return ms + rtt
}

// wgTLSConnect emits a TCP and TLS handshake and returns when the client may
// send its first request.
func (b *builder) wgTLSConnect(ms, rtt float64, flow tcpFlow) float64 {
	b.emit(ms, Up, wgData(flow.handshake), cuventransport.Data)
	t := ms + rtt
	b.emit(t, Down, wgData(flow.handshake), cuventransport.Data)
	b.emit(t+0.1, Up, wgData(flow.ack), cuventransport.Data)
	if b.r.chance(0.5) { // A post-quantum key share makes the ClientHello span two packets.
		b.emit(t+0.2, Up, wgData(wgMTU), cuventransport.Data)
		b.emit(t+0.3, Up, wgData(b.r.between(500, 700)), cuventransport.Data)
	} else {
		b.emit(t+0.2, Up, wgData(b.r.between(560, 700)), cuventransport.Data)
	}
	t = b.wgBurst(t+rtt, rtt, Down, b.r.between(2, 5), flow.ack)
	b.emit(t+0.5, Up, wgData(b.r.between(100, 180)), cuventransport.Data)
	return t + 1
}

func (b *builder) wgPageLoad(ms, rtt float64) float64 {
	t := b.wgDNS(ms, rtt)
	end := t
	for range b.r.between(1, 6) {
		if b.r.chance(0.3) { // HTTP/3 inside the tunnel: inner QUIC.
			end = max(end, b.wgInnerQUIC(t, rtt, b.r.between(2, 12)))
			t += b.r.uniform(0, 40)
			continue
		}
		flow := b.newTCPFlow()
		c := b.wgTLSConnect(t, rtt, flow)
		for range b.r.between(1, 8) {
			b.emit(c, Up, wgData(b.r.between(300, 1100)), cuventransport.Data)
			end = max(end, b.wgBurst(c+rtt, rtt, Down, b.objectPackets(400), flow.ack))
			c += b.r.uniform(0, 30)
		}
		t += b.r.uniform(0, 40)
	}
	return end
}

// wgInnerQUIC emits an HTTP/3 connection inside the tunnel.
func (b *builder) wgInnerQUIC(ms, rtt float64, requests int) float64 {
	b.emit(ms, Up, wgData(wgMTU), cuventransport.Data)
	t := ms + rtt
	for i := range 3 {
		b.emit(t+float64(0.2*float64(i)), Down, wgData(wgMTU), cuventransport.Data)
	}
	b.emit(t+1, Up, wgData(wgMTU), cuventransport.Data)
	end := t + 1
	for range requests {
		b.emit(t+2, Up, wgData(28+b.r.clipped(240, 80, 100, 700)), cuventransport.Data)
		end = max(end, b.wgBurst(t+2+rtt, rtt, Down, b.objectPackets(400), 28+b.r.between(40, 60)))
		t += b.r.uniform(0, 30)
	}
	return end
}

func (b *builder) wgVideo(ms, rtt float64) float64 {
	flow := b.newTCPFlow()
	t := b.wgTLSConnect(b.wgDNS(ms, rtt), rtt, flow)
	for range b.r.between(3, 10) {
		b.emit(t, Up, wgData(b.r.between(300, 700)), cuventransport.Data)
		b.wgBurst(t+rtt, rtt, Down, b.r.between(300, 1200), flow.ack)
		t += b.r.uniform(1500, 4000)
	}
	return t
}

func (b *builder) wgUpload(ms, rtt float64) float64 {
	flow := b.newTCPFlow()
	t := b.wgTLSConnect(b.wgDNS(ms, rtt), rtt, flow)
	end := b.wgBurst(t, rtt, Up, b.r.between(40, 400), flow.ack)
	b.emit(end+rtt, Down, wgData(b.r.between(200, 600)), cuventransport.Data)
	return end + rtt
}

func (b *builder) wgMessaging(ms, rtt float64) float64 {
	t := ms
	for range b.r.between(1, 6) {
		dir := Up
		if b.r.chance(0.5) {
			dir = Down
		}
		b.emit(t, dir, wgData(b.r.between(100, 600)), cuventransport.Data)
		b.emit(t+rtt, other(dir), wgData(52), cuventransport.Data)
		t += b.r.uniform(200, 3000)
	}
	return t
}

// addProbes adds Cuven reachability probes, sent every 15 to 35 seconds and
// answered after one round trip. The trace must be sorted.
func (b *builder) addProbes() {
	end := float64(b.out[len(b.out)-1].Time) / float64(time.Millisecond)
	for ms := b.r.uniform(15000, 35000); ms < end; ms += b.r.uniform(15000, 35000) {
		b.emit(ms, Up, cuventransport.TokenSize, cuventransport.Probe)
		b.emit(ms+b.r.uniform(20, 120), Down, cuventransport.TokenSize, cuventransport.ProbeAck)
	}
}

// addKeepalives adds a WireGuard keepalive whenever the client has sent
// nothing for 25 seconds. The trace must be sorted.
func (b *builder) addKeepalives() {
	var last time.Duration
	n := len(b.out)
	for i := range n {
		p := b.out[i]
		if p.Dir != Up {
			continue
		}
		for at := last + wgKeepaliveGap; at < p.Time; at += wgKeepaliveGap {
			b.out = append(b.out, Packet{Time: at, Dir: Up, Size: wgKeepalive, Kind: cuventransport.Data})
		}
		last = p.Time
	}
}
