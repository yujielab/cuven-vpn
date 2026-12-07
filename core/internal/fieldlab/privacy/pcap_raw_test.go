//go:build fieldlab

package privacy

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// TestReadPcapRawIP reads a one-packet capture with LINKTYPE_RAW (a TUN device): an IPv4 TCP segment with payload.
func TestReadPcapRawIP(t *testing.T) {
	ip := make([]byte, 20+20+5)
	ip[0], ip[9] = 0x45, 6 // IPv4, IHL 5; TCP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], []byte{10, 233, 1, 1})
	copy(ip[16:], []byte{10, 233, 0, 2})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:], 9000)
	binary.BigEndian.PutUint16(tcp[2:], 40000)
	tcp[12], tcp[13] = 5<<4, 0x18 // data offset 5; PSH ACK
	copy(tcp[20:], "hello")
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 101)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:], 1)
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(ip)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(ip)))
	path := filepath.Join(t.TempDir(), "raw.pcap")
	if err := os.WriteFile(path, append(append(hdr, rec...), ip...), 0o600); err != nil {
		t.Fatal(err)
	}
	packets, err := ReadPcap(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 || packets[0].Src != netip.MustParseAddrPort("10.233.1.1:9000") || string(packets[0].Payload) != "hello" {
		t.Fatalf("got %+v", packets)
	}
}
