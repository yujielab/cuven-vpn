package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Per-packet cost of Cuven Solomon's client hot paths with today's defaults on an HTTPS/3 carrier: envelope version
// 4, LOSSY-1 (SeqData through the carrier session's FECSession, clean path: no repairs due), Split for a message too
// large for the room, and the relay's LOSSY-E copy check on receive. Run with
//
//	CUVEN_PERF=1 go test ./wg -run '^$' -bench '^BenchmarkHotDefaults' -benchmem -count=10

// hotV4Codec is a version 4 HTTPS/3 session codec under a fixed exporter (the same on both ends).
func hotV4Codec(tb testing.TB) *cuventransport.Codec {
	tb.Helper()
	s := cuventransport.TLSSession{Version: tls.VersionTLS13, NegotiatedProtocol: http3.NextProtoH3, HandshakeComplete: true,
		ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) {
			return bytes.Repeat([]byte{9}, cuventransport.KeySize), nil
		}}
	c, err := cuventransport.NewHTTPS3CodecV4Session(bytes.Repeat([]byte{7}, cuventransport.KeySize), s, 0, false)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// hotQuicSink is perfDatagramSink with quic-go's own cost of each call: SendDatagram copies the datagram into a frame
// (connection.go sendDatagramCopy), SendDatagramOwned takes it (patch 31).
type hotQuicSink struct {
	perfDatagramSink
	mu    sync.Mutex
	last  []byte
	owned atomic.Uint64
}

func (s *hotQuicSink) SendDatagram(p []byte) error {
	c := append(make([]byte, 0, len(p)), p...)
	s.mu.Lock()
	s.last = c
	s.mu.Unlock()
	return s.perfDatagramSink.SendDatagram(p)
}

func (s *hotQuicSink) SendDatagramOwned(p []byte, bypass bool) error {
	s.mu.Lock()
	s.last = p
	s.mu.Unlock()
	s.owned.Add(1)
	return s.perfDatagramSink.SendDatagramOwned(p, bypass)
}

// hotHTTPS3Writer is perfHTTPS3WriterSealed in front of a hotQuicSink.
func hotHTTPS3Writer(tb testing.TB) (perfQueued, *hotQuicSink) {
	tb.Helper()
	sink := &hotQuicSink{}
	ctx, cancel := context.WithCancel(context.Background())
	carrier := &https3Carrier{
		writer: newDatagramLimiter(sink, 0),
		queue:  sendq.New(quicDataQueue, quicCoverQueue),
		ctx:    ctx, cancel: cancel,
		srtt:   func() time.Duration { return 20 * time.Millisecond },
		sealed: true, owned: sink,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		carrier.writeLoop()
	}()
	tb.Cleanup(func() {
		cancel()
		<-done
	})
	return perfQueued{newPerfDiscard(), carrier}, sink
}

// hotDefaultsManager is a manager whose current carrier is the HTTPS/3 sealed writer with a v4 codec and fec (and
// split when split is set).
func hotDefaultsManager(tb testing.TB, split bool) (*carrierManager, *activeCarrier, *hotQuicSink) {
	tb.Helper()
	carrier, sink := hotHTTPS3Writer(tb)
	m, ac := perfManager(tb, carrier)
	ac.codec = hotV4Codec(tb)
	ac.fec = cuventransport.NewFECSession(clientFECPort{m: m, ac: ac, c: carrier.carrier}, nil, &m.fecCounters, false)
	tb.Cleanup(ac.fec.Close)
	if split {
		ac.splitOut, ac.splitIn = new(cuventransport.SplitSender), cuventransport.NewSplitReassembler()
	}
	return m, ac, sink
}

func BenchmarkHotDefaultsSend(b *testing.B) {
	perfRequire(b)
	for _, size := range []int{64, 1280} {
		b.Run("fec-"+perfSizeName(size), func(b *testing.B) {
			m, _, sink := hotDefaultsManager(b, false)
			message := perfMessage(size)
			b.SetBytes(int64(len(message)))
			b.ReportAllocs()
			for b.Loop() {
				m.sendWireGuard([][]byte{message})
			}
			b.ReportMetric(float64(sink.datagrams.Load())/float64(b.N), "written/op")
		})
	}
	b.Run("split-oversize", func(b *testing.B) {
		m, ac, _ := hotDefaultsManager(b, true)
		message := perfMessage(ac.conn.maxEnvelope()) // larger than the room: two Split envelopes
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			m.sendWireGuard([][]byte{message})
		}
	})
}

func BenchmarkHotDefaultsReceive(b *testing.B) {
	perfRequire(b)
	for _, size := range []int{64, 1280} {
		b.Run("seqdata-"+perfSizeName(size), func(b *testing.B) {
			m, ac, _ := hotDefaultsManager(b, false)
			tx := hotV4Codec(b)
			message := perfMessage(size)
			const ring = 4096
			envelopes := make([][]byte, ring)
			for i := range envelopes {
				payload := cuventransport.AppendSeqData(nil, uint32(i), cuventransport.SeqTLVs{}, message)
				env, err := tx.SealLimit(cuventransport.ServerToClient, cuventransport.SeqData, payload, cuventransport.MaxDatagramSize)
				if err != nil {
					b.Fatal(err)
				}
				envelopes[i] = env
			}
			dst := make([]byte, cuventransport.MaxPayloadSize)
			b.SetBytes(int64(len(message)))
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if i == ring {
					b.StopTimer()
					m, ac, _ = hotDefaultsManager(b, false)
					_ = m
					i = 0
					b.StartTimer()
				}
				buf := envelopeBuffers.Get().(*[cuventransport.MaxDatagramSize]byte)
				n := copy(buf[:], envelopes[i])
				i++
				if _, ok := m.open(inboundItem{buf: buf, n: n, from: ac}, dst); !ok {
					b.Fatal("envelope not opened")
				}
			}
		})
	}
}

// TestFECSealedSend: with fecSealed, a Data message on a carrier with fec leaves through the sealed path (owned by
// quic-go) as one SeqData envelope that the relay's codec opens to the message; off, it takes the queued path.
func TestFECSealedSend(t *testing.T) {
	defer SetFECSealed(true)
	for _, on := range []bool{true, false} {
		SetFECSealed(on)
		m, ac, sink := hotDefaultsManager(t, false)
		message := perfMessage(200)
		message[20] = 0x5a
		m.sendWireGuard([][]byte{message})
		deadline := time.Now().Add(5 * time.Second)
		for sink.datagrams.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		sink.mu.Lock()
		datagram := sink.last
		sink.mu.Unlock()
		if datagram == nil {
			t.Fatalf("fecSealed %v: nothing written", on)
		}
		if got := sink.owned.Load() > 0; got != on {
			t.Fatalf("fecSealed %v: owned handoff %v", on, got)
		}
		if on { // the owned buffer carries the stream ID in front (http3 adds it on the queued path)
			datagram = datagram[ac.conn.(perfQueued).carrier.writer.prefix-1:]
		}
		envelope, ok := cuventransport.ParseConnectUDPDatagram(datagram)
		if !ok {
			t.Fatalf("fecSealed %v: not a CONNECT-UDP datagram", on)
		}
		kind, payload, err := hotV4Codec(t).Open(cuventransport.ClientToServer, envelope)
		if err != nil || kind != cuventransport.SeqData {
			t.Fatalf("fecSealed %v: %v %v", on, kind, err)
		}
		_, _, msg, err := cuventransport.ParseSeqData(payload)
		if err != nil || !bytes.Equal(msg, message) {
			t.Fatalf("fecSealed %v: SeqData %v, message differs", on, err)
		}
	}
}
