package cuventransport

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestBatchWriterReaderRoundTrip: datagrams queued in mixed sizes go out (GSO runs where supported) and come back
// one by one, in order and intact, through a GRO batch reader, and through the one-per-call fallback.
func TestBatchWriterReaderRoundTrip(t *testing.T) {
	for _, cfg := range []SocketBatchConfig{
		{Batch: true, GSO: true, GRO: true},
		{Batch: true},
		{},
	} {
		saved := RelaySocketBatch
		RelaySocketBatch = cfg
		t.Cleanup(func() { RelaySocketBatch = saved })

		rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		reader := newUDPBatchReader(rx, newBatchConn(rx, true), MaxDatagramSize+1, 16)
		to := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		writer := newBatchWriter(tx, newBatchConn(tx, false), to, 16)

		var want [][]byte
		for i := range 40 {
			size := 1200
			if i%7 == 6 {
				size = 300 + i
			}
			p := bytes.Repeat([]byte{byte(i)}, size)
			want = append(want, p)
			if err := writer.write(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.flush(); err != nil {
			t.Fatal(err)
		}
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		from := tx.LocalAddr().(*net.UDPAddr).AddrPort()
		for i, w := range want {
			got, src, err := reader.next()
			if err != nil {
				t.Fatalf("%+v: datagram %d: %v", cfg, i, err)
			}
			if src != netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) || !bytes.Equal(got, w) {
				t.Fatalf("%+v: datagram %d: %d bytes from %v, want %d bytes from %v", cfg, i, len(got), src, len(w), from)
			}
		}
		rx.Close()
		tx.Close()
	}
}
