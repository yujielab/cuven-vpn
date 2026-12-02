package mobile

import (
	"context"
	"io"
	"testing"
)

// discardTunnel accepts every packet and, for reads, returns packet again and again: burst packets per ReadBatch.
type discardTunnel struct {
	packet []byte
	burst  int
	left   int
}

func (*discardTunnel) WritePacket([]byte) error { return nil }

func (d *discardTunnel) ReadPacket(context.Context) ([]byte, error) {
	d.left = d.burst - 1
	return d.packet, nil
}

func (d *discardTunnel) TryReadPacket() []byte {
	if d.left == 0 {
		return nil
	}
	d.left--
	return d.packet
}

func (*discardTunnel) Close() error { return nil }

func benchEngine(b *testing.B, policy packetPolicy, tun *discardTunnel) *Engine {
	engine := NewEngine()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, policy, open); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(engine.Stop)
	return engine
}

// BenchmarkEngineWriteBatch measures the outbound path of the engine for a batch of 64 full-size UDP packets: the
// slots of ROADMAP16 decision 7 with no shield, policy, connection tracking (高安全模式) and the flow detector.
func BenchmarkEngineWriteBatch(b *testing.B) {
	packet := testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, testUDP(50000, 443, make([]byte, 1172)))
	packets := make([][]byte, maxBatchPackets)
	for i := range packets {
		packets[i] = packet
	}
	batch := encodeTestBatch(packets...)
	for _, test := range []struct {
		name   string
		policy packetPolicy
	}{
		{"normal", packetPolicy{}},
		{"highSecurity", packetPolicy{blockPlainDNS: true, filterInbound: true}},
	} {
		b.Run(test.name, func(b *testing.B) {
			engine := benchEngine(b, test.policy, &discardTunnel{})
			b.SetBytes(int64(len(batch)))
			b.ReportAllocs()
			for b.Loop() {
				if err := engine.WriteBatch(batch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkEngineReadBatch measures the inbound path for batches of 64 full-size UDP packets.
func BenchmarkEngineReadBatch(b *testing.B) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	outbound := testIPv4(local, remote, protocolUDP, testUDP(50000, 443, []byte("query")))
	reply := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, make([]byte, 1172)))
	for _, test := range []struct {
		name   string
		policy packetPolicy
	}{
		{"normal", packetPolicy{}},
		{"highSecurity", packetPolicy{blockPlainDNS: true, filterInbound: true}},
	} {
		b.Run(test.name, func(b *testing.B) {
			tun := &discardTunnel{packet: reply, burst: maxBatchPackets}
			engine := benchEngine(b, test.policy, tun)
			if err := engine.WriteBatch(encodeTestBatch(outbound)); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(maxBatchPackets * len(reply)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := engine.ReadBatch(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
