package cuventransport

import (
	"bytes"
	"testing"
)

// The fast path and the control arm produce the same envelopes and open each other's.
func TestV4FastPathMatchesControl(t *testing.T) {
	defer func(v bool) { V4FastPath = v }(V4FastPath)
	for _, chacha := range []bool{false, true} {
		derived := bytes.Repeat([]byte{7}, KeySize)
		fast, _ := newV4Codec(derived, chacha, false)
		ctrl, _ := newV4Codec(derived, chacha, false)
		payload := bytes.Repeat([]byte{0xab}, 300)
		for i := 0; i < 64; i++ {
			V4FastPath = true
			a, err := fast.sealV4Size(ClientToServer, Data, payload, 400)
			if err != nil {
				t.Fatal(err)
			}
			V4FastPath = false
			b, err := ctrl.sealV4Size(ClientToServer, Data, payload, 400)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a, b) {
				t.Fatalf("chacha=%v envelope %d differs", chacha, i)
			}
			V4FastPath = i%2 == 0
			kind, got, err := ctrl.openV4(ClientToServer, nil, a)
			if err != nil || kind != Data || !bytes.Equal(got, payload) {
				t.Fatalf("chacha=%v open %d: %v", chacha, i, err)
			}
		}
	}
}

func BenchmarkV4Seal(b *testing.B) {
	for _, fast := range []bool{false, true} {
		name := "control"
		if fast {
			name = "fast"
		}
		b.Run(name, func(b *testing.B) {
			defer func(v bool) { V4FastPath = v }(V4FastPath)
			V4FastPath = fast
			c, _ := newV4Codec(bytes.Repeat([]byte{7}, KeySize), false, false)
			payload := make([]byte, 1280)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.sealV4Size(ClientToServer, Data, payload, 1320); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkV4Open(b *testing.B) {
	for _, fast := range []bool{false, true} {
		name := "control"
		if fast {
			name = "fast"
		}
		b.Run(name, func(b *testing.B) {
			defer func(v bool) { V4FastPath = v }(V4FastPath)
			V4FastPath = fast
			derived := bytes.Repeat([]byte{7}, KeySize)
			tx, _ := newV4Codec(derived, false, false)
			rx, _ := newV4Codec(derived, false, false)
			packets := make([][]byte, 4096)
			for i := range packets {
				packets[i], _ = tx.sealV4Size(ClientToServer, Data, make([]byte, 1280), 1320)
			}
			dst := make([]byte, 0, 1400)
			b.SetBytes(1280)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if i == len(packets) {
					b.StopTimer()
					rx, _ = newV4Codec(derived, false, false)
					i = 0
					b.StartTimer()
				}
				if _, _, err := rx.openV4(ClientToServer, dst, packets[i]); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}
