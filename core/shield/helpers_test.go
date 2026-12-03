package shield

import (
	"crypto/tls"

	"encoding/binary"
	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
	"net"
	"testing"
	"time"
)

var (
	device4 = []byte{10, 7, 0, 2}
	server4 = []byte{93, 184, 216, 34}
	device6 = []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	server6 = []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34}
)

// tcpPacket builds a device→server TCP segment (v6 when the addresses are 16 bytes).
func tcpPacket(src, dst []byte, sport, dport uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	v6 := len(src) == 16
	b, ip := newIP(v6, src, dst, protoTCP, 20+len(payload))
	t := b[ip:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 65535)
	copy(t[20:], payload)
	setTransportChecksum(b, v6, ip, protoTCP)
	return b
}

func udpPacket(src, dst []byte, sport, dport uint16, payload []byte) []byte {
	v6 := len(src) == 16
	b, ip := newIP(v6, src, dst, protoUDP, 8+len(payload))
	u := b[ip:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	setTransportChecksum(b, v6, ip, protoUDP)
	return b
}

// realHello returns the TLS records of a crypto/tls client's first flight for serverName.
func realHello(t testing.TB, serverName string, postQuantum bool) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		config := &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == ""}
		if !postQuantum {
			config.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		conn := tls.Client(client, config)
		_ = conn.Handshake()
		_ = conn.Close()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := server.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			t.Fatalf("read the ClientHello: %v", err)
		}
		if len(out) >= 5 && len(out) >= 5+int(binary.BigEndian.Uint16(out[3:5])) {
			return out
		}
	}
}

// promoted returns the built-in catalogue with every service promoted to the verified tier, for tests of the
// blocking paths (the built-in itself blocks only what the Tracker Lab verified).
func promoted() *trackerdata.Catalog {
	c := *trackerdata.Builtin()
	c.Services = append([]trackerdata.Service(nil), c.Services...)
	for i := range c.Services {
		c.Services[i].Tier = trackerdata.TierVerified
	}
	return &c
}

// testShield returns a shield with a controllable clock (milliseconds); without a catalogue it uses promoted().
func testShield(t testing.TB, config Config) (*Shield, *uint32) {
	t.Helper()
	if config.Catalog == nil {
		config.Catalog, config.Version = promoted(), 1
	}
	s := New(config)
	now := new(uint32)
	*now = 1000
	s.clock = func() uint32 { return *now }
	return s, now
}

// devicePackets splits the shield's device batch.
func devicePackets(s *Shield) [][]byte {
	batch := s.DevicePackets()
	var out [][]byte
	for len(batch) >= 2 {
		n := int(binary.BigEndian.Uint16(batch))
		out = append(out, batch[2:2+n])
		batch = batch[2+n:]
	}
	return out
}

// checksumOK verifies the IPv4 header and the transport checksum of a packet.
func checksumOK(b []byte) bool {
	var p pkt
	v6 := b[0]>>4 == 6
	if !v6 && fold(checksum(b[:int(b[0]&0x0f)*4], 0)) != 0 {
		return false
	}
	ip := 20
	proto := b[9]
	if v6 {
		ip, proto = 40, b[6]
	}
	if proto == protoICMP {
		return fold(checksum(b[ip:], 0)) == 0
	}
	if parse(b, &p) {
		return fold(checksum(b[ip:p.end], pseudo(v6, p.src(), p.dst(), proto, p.end-ip))) == 0
	}
	src, dst := b[8:24], b[24:40]
	return fold(checksum(b[ip:], pseudo(true, src, dst, proto, len(b)-ip))) == 0
}

// pairs returns remembered 放行 pairs for ids, named as the shield's catalogue in force names them.
func pairs(s *Shield, ids ...uint16) []ServiceRef {
	var refs []ServiceRef
	for _, id := range ids {
		refs = append(refs, ServiceRef{ID: id, Name: s.set.Load().serviceName(id)})
	}
	return refs
}
