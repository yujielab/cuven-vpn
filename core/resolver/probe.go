package resolver

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// The authenticated DNS path probe (DESIGN13 C6, 「DNS 路径自检」): the app asks TXT <hex(nonce‖tag)>.<ns>.<zone>
// through the system's resolver; only this tunnel's resolver knows Kp and answers hex(HMAC(Kp, "ok"‖nonce)[:8]).
// A valid answer proves the system's DNS reaches this resolver, on a re-signed device too; a counter delta could not
// tell our resolver from any NODATA resolver. A probe name with a wrong tag gets what a standard resolver returns
// there (it goes upstream like any name), so the label never marks the product; <ns> is derived from Kp, not a name.
//
//	Kp  = HKDF-SHA256(secret = K, salt = none, info = "cuven/dns-probe", 32 bytes), K the mailbox key
//	ns  = hex(HMAC-SHA256(Kp, "ns")[:5])                       10 characters
//	tag = HMAC-SHA256(Kp, nonce)[:8]                           nonce: 8 random bytes per probe
//	q   = hex(nonce ‖ tag) "." ns "." zone                     TXT
//	a   = hex(HMAC-SHA256(Kp, "ok" ‖ nonce)[:8])               one TXT string, TTL 0

const (
	probeLabel    = "cuven/dns-probe"
	probeNonceLen = 8
	probeTagLen   = 8
	probeNSLen    = 5
)

// Probe holds the probe's key and the names it answers.
type Probe struct {
	kp   [32]byte
	ns   [2 * probeNSLen]byte
	zone []byte // lowercase, no trailing dot
}

// NewProbe derives the probe key from the mailbox key k and answers under zone (G12 chooses it).
func NewProbe(k []byte, zone string) (*Probe, error) {
	if len(k) < 16 || len(zone) == 0 || len(zone) > 200 {
		return nil, errors.New("resolver: probe needs a key and a zone")
	}
	kp, err := hkdf.Key(sha256.New, k, nil, probeLabel, 32)
	if err != nil {
		return nil, err
	}
	p := &Probe{}
	copy(p.kp[:], kp)
	clear(kp)
	mac := p.mac([]byte("ns"))
	hex.Encode(p.ns[:], mac[:probeNSLen])
	for i := range len(zone) {
		c := zone[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		p.zone = append(p.zone, c)
	}
	if p.zone[len(p.zone)-1] == '.' {
		p.zone = p.zone[:len(p.zone)-1]
	}
	return p, nil
}

func (p *Probe) mac(parts ...[]byte) [32]byte {
	h := hmac.New(sha256.New, p.kp[:])
	for _, part := range parts {
		h.Write(part)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Name returns the probe's query name for nonce (the app's side; used by tests and as the reference for the app).
func (p *Probe) Name(nonce [probeNonceLen]byte) string {
	tag := p.mac(nonce[:])
	var label [2 * (probeNonceLen + probeTagLen)]byte
	hex.Encode(label[:2*probeNonceLen], nonce[:])
	hex.Encode(label[2*probeNonceLen:], tag[:probeTagLen])
	return string(label[:]) + "." + string(p.ns[:]) + "." + string(p.zone)
}

// Expected returns the TXT string a genuine answer for nonce carries (the app's check).
func (p *Probe) Expected(nonce [probeNonceLen]byte) string {
	mac := p.mac([]byte("ok"), nonce[:])
	return hex.EncodeToString(mac[:8])
}

// answer returns the TXT string for name (lowercase, no trailing dot) when name is a valid probe, comparing the tag
// in constant time.
func (p *Probe) answer(name []byte, out *[16]byte) bool {
	const labelLen = 2 * (probeNonceLen + probeTagLen)
	suffixLen := 1 + len(p.ns) + 1 + len(p.zone)
	if len(name) != labelLen+suffixLen || name[labelLen] != '.' || name[labelLen+1+len(p.ns)] != '.' ||
		string(name[labelLen+1:labelLen+1+len(p.ns)]) != string(p.ns[:]) || string(name[labelLen+2+len(p.ns):]) != string(p.zone) {
		return false
	}
	var raw [probeNonceLen + probeTagLen]byte
	if _, err := hex.Decode(raw[:], name[:labelLen]); err != nil {
		return false
	}
	want := p.mac(raw[:probeNonceLen])
	if !hmac.Equal(want[:probeTagLen], raw[probeNonceLen:]) {
		return false
	}
	ok := p.mac([]byte("ok"), raw[:probeNonceLen])
	hex.Encode(out[:], ok[:8])
	return true
}

// appendTXT appends the answer to a TXT question with one string, TTL 0.
func appendTXT(b []byte, msg []byte, m *message, text []byte) []byte {
	flags := uint16(0x8000|0x0080) | m.h.flags&0x0110
	b = appendHeader(b, m.h.id, flags, 1, 0, boolCount(m.opt.present))
	b = append(b, msg[m.q.start:m.q.end]...)
	b = append(b, 0xc0, dnsHeaderLen, 0, typeTXT, 0, classINET, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(1+len(text)))
	b = append(b, byte(len(text)))
	b = append(b, text...)
	if m.opt.present {
		b = appendOPT(b, upstreamUDPSize, 0, 0, m.opt.flags&0x8000, nil)
	}
	return b
}
