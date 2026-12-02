//go:build advlab

package capture

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

func TestPacketConnRecords(t *testing.T) {
	rec := NewRecorder()
	a, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	b, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer a.Close()
	defer b.Close()
	client := &PacketConn{PacketConn: a, Rec: rec, Dir: trace.Up}
	if _, err := client.WriteTo(append([]byte{0xc0}, make([]byte, 1199)...), b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, from, _ := b.ReadFrom(buf)
	_, _ = b.WriteTo([]byte{0x40, 1, 2}, from)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := client.ReadFrom(buf); err != nil || n != 1200 {
		t.Fatal(err)
	}
	tr := rec.Trace(trace.Meta{Name: "p", Source: trace.SourceInProcess})
	if err := tr.Validate(); err != nil || len(tr.Records) != 2 {
		t.Fatalf("%+v %v", tr.Records, err)
	}
	if r := tr.Records[0]; r.Dir != trace.Up || r.Size != 1200 || r.Class != trace.ClassQUICLong {
		t.Fatalf("first %+v", r)
	}
	if r := tr.Records[1]; r.Dir != trace.Down || r.Size != 3 || r.Class != trace.ClassQUICShort {
		t.Fatalf("second %+v", r)
	}
}

// TestConnRecordsTLSRecords records a real TLS 1.3 handshake and one application write as TLS records.
func TestConnRecordsTLSRecords(t *testing.T) {
	rec := NewRecorder()
	c1, c2 := net.Pipe()
	client := &Conn{Conn: c1, Rec: rec, Dir: trace.Up}
	cert := testCert(t)
	done := make(chan error, 1)
	go func() {
		srv := tls.Server(c2, &tls.Config{Certificates: []tls.Certificate{cert}})
		buf := make([]byte, 100)
		_, err := io.ReadFull(srv, buf)
		srv.Close()
		done <- err
	}()
	tc := tls.Client(client, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if _, err := tc.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	tr := rec.Trace(trace.Meta{Name: "t", Source: trace.SourceInProcess})
	ups, downs := 0, 0
	for _, r := range tr.Records {
		if r.Class != trace.ClassTLSRecord {
			t.Fatalf("record %+v is not a TLS record", r)
		}
		if r.Dir == trace.Up {
			ups++
		} else {
			downs++
		}
	}
	// ClientHello; ChangeCipherSpec, Finished, the data (the client may coalesce): at least 3 up, 1+ down.
	if ups < 3 || downs < 1 {
		t.Fatalf("%d up, %d down: %+v", ups, downs, tr.Records)
	}
}

// pcapFile builds a classic little-endian pcap of raw IP packets.
func pcapFile(packets [][]byte) []byte {
	var b bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 101)
	b.Write(hdr)
	for i, p := range packets {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:], 1700000000)
		binary.LittleEndian.PutUint32(rec[4:], uint32(i*1000))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(p)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(p)))
		b.Write(rec)
		b.Write(p)
	}
	return b.Bytes()
}

func udp4(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[9] = 0x45, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], src[:])
	copy(p[16:], dst[:])
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

func tcp6(src, dst [16]byte, sport, dport uint16, payload int) []byte {
	p := make([]byte, 60+payload)
	p[0], p[6] = 0x60, 6
	binary.BigEndian.PutUint16(p[4:], uint16(20+payload))
	copy(p[8:], src[:])
	copy(p[24:], dst[:])
	binary.BigEndian.PutUint16(p[40:], sport)
	binary.BigEndian.PutUint16(p[42:], dport)
	p[52] = 5 << 4
	return p
}

func TestReadPcap(t *testing.T) {
	c, s := [4]byte{10, 0, 0, 2}, [4]byte{203, 0, 113, 5}
	var c6, s6 [16]byte
	c6[15], s6[15] = 2, 5
	file := pcapFile([][]byte{
		udp4(c, s, 50000, 443, append([]byte{0xc3}, make([]byte, 1199)...)), // client Initial
		udp4(s, c, 443, 50000, append([]byte{0xc0}, make([]byte, 999)...)),  // server long header
		udp4(c, s, 50000, 443, []byte{0x41, 0, 0}),                          // short header
		udp4(c, s, 50001, 53, []byte{1, 2, 3}),                              // another port: dropped
		tcp6(c6, s6, 40000, 443, 0),                                         // SYN (second flow)
		tcp6(s6, c6, 443, 40000, 517),                                       // server data
	})
	frag := udp4(c, s, 50000, 443, []byte{0xc3, 1})
	frag[6] = 0x20 // More fragments.
	file = append(file, pcapFile([][]byte{frag})[24:]...)
	tr, err := ReadPcap(bytes.NewReader(file), 443, trace.Meta{Name: "lab/1", Source: trace.SourceLab})
	if err != nil {
		t.Fatal(err)
	}
	want := []trace.Record{
		{T: 0, Dir: trace.Up, Size: 1200, Class: trace.ClassQUICLong},
		{T: time.Millisecond, Dir: trace.Down, Size: 1000, Class: trace.ClassQUICLong},
		{T: 2 * time.Millisecond, Dir: trace.Up, Size: 3, Class: trace.ClassQUICShort},
		{T: 4 * time.Millisecond, Dir: trace.Up, Size: 1, Class: trace.ClassTCPControl, Flow: 1},
		{T: 5 * time.Millisecond, Dir: trace.Down, Size: 517, Class: trace.ClassTCP, Flow: 1},
	}
	if len(tr.Records) != len(want) {
		t.Fatalf("%+v", tr.Records)
	}
	for i := range want {
		if tr.Records[i] != want[i] {
			t.Fatalf("record %d: %+v, want %+v", i, tr.Records[i], want[i])
		}
	}
	if tr.Meta.Notes != "skipped-ip-fragments=1" {
		t.Fatalf("notes %q", tr.Meta.Notes)
	}
	var out bytes.Buffer
	if err := trace.Write(&out, tr); err != nil || bytes.Contains(out.Bytes(), []byte("203.0.113")) {
		t.Fatalf("written trace: %v", err)
	}
	if _, err := ReadPcap(bytes.NewReader([]byte("not a pcap file at all!!")), 443, tr.Meta); err == nil {
		t.Fatal("read garbage")
	}
}

func FuzzReadPcap(f *testing.F) {
	f.Add(pcapFile([][]byte{udp4([4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, 1, 443, []byte{0xc0, 1})}))
	f.Fuzz(func(t *testing.T, data []byte) {
		tr, err := ReadPcap(bytes.NewReader(data), 443, trace.Meta{Name: "f", Source: trace.SourceLab})
		if err == nil && tr.Validate() != nil {
			t.Fatal("invalid trace returned without error")
		}
	})
}

// TestTLSSplitter feeds two records byte by byte, then a non-TLS stream.
func TestTLSSplitter(t *testing.T) {
	var s tlsSplitter
	var got []int
	emit := func(n int, c trace.Class) {
		if c != trace.ClassTLSRecord {
			t.Fatalf("class %d", c)
		}
		got = append(got, n)
	}
	stream := []byte{23, 3, 3, 0, 3, 1, 2, 3, 23, 3, 3, 0, 1, 9}
	for i := range stream {
		s.feed(stream[i:i+1], emit)
	}
	if len(got) != 2 || got[0] != 8 || got[1] != 6 {
		t.Fatalf("records %v", got)
	}
	var plain tlsSplitter
	total := 0
	plain.feed([]byte("GE"), func(n int, c trace.Class) { t.Fatal("emitted before a header") })
	plain.feed([]byte("T / HTTP/1.1\r\n"), func(n int, c trace.Class) {
		if c != trace.ClassTCP {
			t.Fatalf("class %d", c)
		}
		total += n
	})
	if total != len("GET / HTTP/1.1\r\n")-len("GE")+2 && total == 0 {
		t.Fatalf("plain bytes %d", total)
	}
}
