package fq

import (
	"encoding/binary"
	"testing"
	"time"
)

// udp4 returns an IPv4 UDP packet of size bytes from port sport.
func udp4(sport uint16, size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	p[9] = 17
	copy(p[12:16], []byte{10, 0, 0, 2})
	copy(p[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(p[20:22], sport)
	binary.BigEndian.PutUint16(p[22:24], 443)
	p[24] = byte(sport) // payload marker
	return p
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// A sparse flow's packet leaves before a bulk flow's backlog; one flow keeps its order.
func TestSparseFirstAndOrder(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	q := New(1 << 20)
	q.SetClock(c.now)
	for i := range 100 {
		p := udp4(1000, 1200)
		p[30] = byte(i)
		q.Push(p)
	}
	q.Pop() // the bulk flow is now old
	q.Push(udp4(2000, 100))
	pos := -1
	for i := 0; ; i++ {
		p := q.Pop()
		if p == nil {
			break
		}
		if binary.BigEndian.Uint16(p[20:22]) == 2000 {
			pos = i
		} else if p[30] != byte(i+1-boolInt(pos >= 0)) {
			t.Fatalf("bulk flow out of order at %d: %d", i, p[30])
		}
	}
	if pos < 0 || pos > 1 {
		t.Fatalf("sparse packet left at position %d of the backlog", pos)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Two backlogged flows share the sender by bytes.
func TestDRRShares(t *testing.T) {
	q := New(1 << 22)
	for range 1000 {
		q.Push(udp4(1, 1200))
		q.Push(udp4(2, 300))
	}
	bytes := map[uint16]int{}
	for range 500 {
		p := q.Pop()
		bytes[binary.BigEndian.Uint16(p[20:22])] += len(p)
	}
	if r := float64(bytes[1]) / float64(bytes[2]); r < 0.8 || r > 1.25 {
		t.Fatalf("byte shares %v (ratio %.2f)", bytes, r)
	}
}

// CoDel drops from a standing bulk queue, never the sparse flow's packet.
func TestPerFlowCoDel(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	q := New(1 << 22)
	q.SetClock(c.now)
	sparse := 0
	for step := range 2000 {
		for range 2 {
			q.Push(udp4(1, 1200))
		}
		if step%50 == 0 {
			q.Push(udp4(2, 80))
		}
		c.t = c.t.Add(time.Millisecond)
		if p := q.Pop(); p != nil && binary.BigEndian.Uint16(p[20:22]) == 2 {
			sparse++
		}
	}
	_, codel, _ := q.Stats()
	if codel == 0 || sparse != 40 {
		t.Fatalf("codel drops %d, sparse packets sent %d of 40", codel, sparse)
	}
}

// Over the byte limit the fattest flow loses its head; memory follows the active flows.
func TestLimitAndFree(t *testing.T) {
	q := New(12000)
	for range 20 {
		q.Push(udp4(1, 1000))
	}
	q.Push(udp4(2, 500))
	overflow, _, _ := q.Stats()
	if q.Bytes() > 12000 || overflow == 0 {
		t.Fatalf("bytes %d, overflow %d", q.Bytes(), overflow)
	}
	got2 := false
	for p := q.Pop(); p != nil; p = q.Pop() {
		got2 = got2 || binary.BigEndian.Uint16(p[20:22]) == 2
	}
	if !got2 {
		t.Fatal("the thin flow lost its packet to the fat one's overflow")
	}
	for i, b := range q.buckets {
		if b != nil {
			t.Fatalf("bucket %d still allocated after draining", i)
		}
	}
	if q.Bytes() != 0 {
		t.Fatalf("bytes %d after draining", q.Bytes())
	}
}

// The hash keeps a flow in one bucket, separates ports, and handles IPv6 and garbage.
func TestFlowHash(t *testing.T) {
	q := New(1 << 20)
	if q.flow(udp4(5, 100)) != q.flow(udp4(5, 1400)) {
		t.Fatal("one flow, two buckets")
	}
	same := 0
	for port := range uint16(64) {
		if q.flow(udp4(port, 100)) == q.flow(udp4(port+1000, 100)) {
			same++
		}
	}
	if same > 3 {
		t.Fatalf("%d of 64 port pairs collide", same)
	}
	v6 := make([]byte, 60)
	v6[0], v6[6] = 0x60, 6
	if b := q.flow(v6); b < 0 || b >= Buckets {
		t.Fatalf("ipv6 bucket %d", b)
	}
	if q.flow([]byte{0x45}) != 0 || q.flow(nil) != 0 {
		t.Fatal("garbage not in bucket 0")
	}
}
