package netpath

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv4"
)

// Endpoint hopping (DESIGN15 I8, WP-HOP; 实验性, off by default).
//
// A relay with a routed IPv6 /64 (the installer adds a local route, so its [::]:443 sockets accept on the whole
// prefix) or a REDIRECT-ed UDP port range (to :443) is reachable at many addresses. The relay advertises a
// relay-wide hop secret for the day; hop i is a pure function of it, so the client keeps nothing beyond memory and
// no hop identifies a device. Every hop is a real QUIC path (AddPath, Probe, Switch): a fresh connection ID per
// 4-tuple (RFC 9000 §9.5), with the socket's DF, PMTUD, GSO and ECN kept (a hop keeps the dialed address's
// family).
//
// The QUIC connection keeps the relay's QR address as its remote. A hop socket rewrites the destination of what
// quic-go sends there to the hop target, and the source of what arrives from the target back to the QR address,
// so quic-go's path state stays on one remote while the packets use another.

// HopSecret is the relay's hop secret for the UTC day of now: HKDF-SHA256 of the relay's TLS private key bytes
// with info "cuven/hop" ‖ YYYYMMDD. It is relay-wide (every device gets the same one, so it identifies none),
// stable across restarts without new storage, and changes daily. It returns nil for an empty key.
func HopSecret(key []byte, now time.Time) []byte {
	if len(key) == 0 {
		return nil
	}
	info := "cuven/hop" + now.UTC().Format("20060102")
	secret, err := hkdf.Key(sha256.New, key, nil, info, 32)
	if err != nil {
		return nil
	}
	return secret
}

// HopAddress returns hop address i in prefix (at most 64 bits, normally the relay's /64): the prefix's first
// 64 bits followed by the first 8 bytes of HMAC-SHA256(secret, "hop" ‖ i). It returns the zero Addr when prefix is
// not an IPv6 prefix of at most 64 bits or secret is empty.
func HopAddress(prefix netip.Prefix, secret []byte, i uint32) netip.Addr {
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() < 0 || prefix.Bits() > 64 || len(secret) == 0 {
		return netip.Addr{}
	}
	sum := hopMAC(secret, i)
	a := prefix.Masked().Addr().As16()
	copy(a[8:], sum[:8])
	return netip.AddrFrom16(a)
}

// HopPort returns hop port i in [lo, hi], or 0 for an empty range or secret.
func HopPort(lo, hi uint16, secret []byte, i uint32) uint16 {
	if hi < lo || len(secret) == 0 {
		return 0
	}
	sum := hopMAC(secret, i)
	span := uint64(hi-lo) + 1
	return lo + uint16(binary.BigEndian.Uint64(sum[8:16])%span)
}

func hopMAC(secret []byte, i uint32) []byte {
	mac := hmac.New(sha256.New, secret)
	var b [7]byte
	copy(b[:], "hop")
	binary.BigEndian.PutUint32(b[3:], i)
	mac.Write(b[:])
	return mac.Sum(nil)
}

// hopRaw sends what quic-go addresses to remote to target, and reports what arrives from target as coming from
// remote.
type hopRaw struct {
	rawSocket
	remote, target netip.AddrPort
}

func (h hopRaw) dest(addr net.Addr) net.Addr {
	if ap, ok := addrPortOf(addr); ok && ap == h.remote {
		return net.UDPAddrFromAddrPort(h.target)
	}
	return addr
}

func (h hopRaw) source(addr net.Addr) net.Addr {
	if ap, ok := addrPortOf(addr); ok && ap == h.target {
		return net.UDPAddrFromAddrPort(h.remote)
	}
	return addr
}

func (h hopRaw) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if to, ok := h.dest(addr).(*net.UDPAddr); ok {
		addr = to
	}
	return h.rawSocket.WriteMsgUDP(b, oob, addr)
}

func (h hopRaw) WriteTo(b []byte, addr net.Addr) (int, error) {
	return h.rawSocket.WriteTo(b, h.dest(addr))
}

func (h hopRaw) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := h.rawSocket.ReadFrom(b)
	return n, h.source(addr), err
}

func (h hopRaw) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	n, err := h.rawSocket.ReadBatch(ms, flags)
	for i := range n {
		ms[i].Addr = h.source(ms[i].Addr)
	}
	return n, err
}
