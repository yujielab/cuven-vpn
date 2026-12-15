package cuventransport

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// udpFECPipe is one direction of a lossy datagram path between two UDPTermFECs, with QUIC-like packet counts.
type udpFECPipe struct {
	mu         sync.Mutex
	rng        *rand.Rand
	loss       float64
	room       int
	delay      time.Duration
	peer       *UDPTermFEC
	sent, lost atomic.Uint64
	deliver    func(flow uint64, payload []byte)
}

func (p *udpFECPipe) SendFEC(kind Kind, body []byte) error {
	if len(body) > p.room {
		return errSeqData // too large: nothing sent
	}
	p.sent.Add(1)
	p.mu.Lock()
	drop := p.rng.Float64() < p.loss
	p.mu.Unlock()
	if drop {
		p.lost.Add(1)
		return nil
	}
	b := bytes.Clone(body)
	time.AfterFunc(p.delay, func() { p.peer.Receive(kind, b, p.deliver) })
	return nil
}

func (p *udpFECPipe) BodyRoom() int                       { return p.room }
func (p *udpFECPipe) RTT() (time.Duration, time.Duration) { return 2 * p.delay, 2 * p.delay }
func (p *udpFECPipe) Packets() (uint64, uint64)           { return p.sent.Load(), p.lost.Load() }

// udpFECRun sends n datagrams of size bytes on flow 7 from a to b, one every gap, with loss each way; it returns the
// share delivered and whether a sent any through FEC.
func udpFECRun(t *testing.T, loss float64, n, size, room int) (delivered float64, fecSent uint64, split uint64) {
	synctest.Test(t, func(t *testing.T) {
		ab := &udpFECPipe{rng: rand.New(rand.NewPCG(1, 2)), loss: loss, room: room, delay: 40 * time.Millisecond}
		ba := &udpFECPipe{rng: rand.New(rand.NewPCG(3, 4)), loss: loss, room: room, delay: 40 * time.Millisecond}
		var ca, cb UDPTermFECCounters
		a, b := NewUDPTermFEC(ab, nil, &ca), NewUDPTermFEC(ba, nil, &cb)
		ab.peer, ba.peer = b, a
		a.Accept()
		b.Accept()
		got := make([]bool, n)
		var mu sync.Mutex
		ab.deliver = func(flow uint64, p []byte) {
			if flow != 7 || len(p) != size {
				t.Errorf("flow %d, %d bytes", flow, len(p))
				return
			}
			mu.Lock()
			got[binary.BigEndian.Uint32(p)] = true
			mu.Unlock()
		}
		ba.deliver = func(uint64, []byte) {}
		msg := make([]byte, size)
		for i := range n {
			binary.BigEndian.PutUint32(msg, uint32(i))
			if !a.Send(7, msg) {
				// plain: the same path, no FEC (the caller's own datagram)
				ab.sent.Add(1)
				ab.mu.Lock()
				drop := ab.rng.Float64() < loss
				ab.mu.Unlock()
				if drop {
					ab.lost.Add(1)
				} else {
					mu.Lock()
					got[i] = true
					mu.Unlock()
				}
			}
			if i%10 == 0 { // the peer's own traffic, which carries its loss reports
				_ = b.Send(9, []byte{1})
			}
			time.Sleep(4 * time.Millisecond) // 250 packets/s, as the real-time measure
		}
		time.Sleep(2 * time.Second)
		a.Close()
		b.Close()
		synctest.Wait()
		k := 0
		for _, g := range got[n/4:] { // after the gate's onset, as R18 found
			if g {
				k++
			}
		}
		delivered = float64(k) / float64(n-n/4)
		fecSent, split = ca.Sent.Load(), ca.Split.Load()
	})
	return
}

func TestUDPTermFECCleanPathIsPlain(t *testing.T) {
	d, sent, _ := udpFECRun(t, 0, 2000, 1000, 1300)
	if sent != 0 || d != 1 {
		t.Fatalf("clean path: %d sent through FEC, delivered %.3f; want 0 and 1", sent, d)
	}
}

func TestUDPTermFECRepairsLoss(t *testing.T) {
	for _, loss := range []float64{0.03, 0.10} {
		d, sent, _ := udpFECRun(t, loss, 3000, 1000, 1300)
		t.Logf("loss %.0f %%: delivered %.4f, %d through FEC", loss*100, d, sent)
		if sent == 0 || d < 0.995 {
			t.Fatalf("loss %.0f %%: delivered %.4f (%d through FEC); want ≥ 0.995", loss*100, d, sent)
		}
	}
}

func TestUDPTermFECSplitsOversize(t *testing.T) {
	d, sent, split := udpFECRun(t, 0.10, 3000, 1252, 1000)
	t.Logf("delivered %.4f, %d through FEC, %d split", d, sent, split)
	if split == 0 || d < 0.99 {
		t.Fatalf("delivered %.4f, %d split; want splits and ≥ 0.99", d, split)
	}
}
