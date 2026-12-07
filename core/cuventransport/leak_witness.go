package cuventransport

import (
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// The leak self-check's witness (DESIGN19 PRIV-3, 泄漏自检). The app asks its own relay whether a request it sent on
// a socket bound to the physical interface arrived from outside the tunnel. It is one more speed test route below
// the key's prefix, behind the same exporter-bound authorization, limits and decoy fallback (speed.go), so it adds no
// unauthenticated parsing and no fingerprint:
//
//	GET <prefix>/speed/witness?n=<32 hex digits>   200, a WitnessBodySize body (WitnessAnswer)
//
// The relay judges the request's source address only: from outside the tunnel when it is a public unicast address,
// from inside when it is not (the tunnel's inner addresses are private, unique-local or carrier-grade NAT ranges;
// a request through the tunnel to the relay's own address keeps its inner source). It keeps nothing and logs
// nothing; the answer echoes the client's nonce and carries one status byte, padded to a fixed size.
const (
	// SpeedWitnessRoute is the witness route below a key's prefix.
	SpeedWitnessRoute = "/speed/witness"
	// WitnessBodySize is the size of every witness answer.
	WitnessBodySize = 256
	// WitnessNonceSize is the size of the client's nonce.
	WitnessNonceSize = 16

	witnessMagic   = "CUVENWIT"
	witnessVersion = 1
)

// Witness statuses.
const (
	WitnessOutside byte = 'O' // the request came from a public address: outside the tunnel
	WitnessInside  byte = 'I' // the request came from a private address: the tunnel (or a LAN path)
)

// WitnessAnswer is a parsed witness answer.
type WitnessAnswer struct {
	Status byte
	Nonce  [WitnessNonceSize]byte
}

// AppendWitnessAnswer appends a witness answer's body.
func AppendWitnessAnswer(b []byte, a WitnessAnswer) []byte {
	start := len(b)
	b = append(b, witnessMagic...)
	b = append(b, witnessVersion, a.Status)
	b = append(b, a.Nonce[:]...)
	for len(b)-start < WitnessBodySize {
		b = append(b, 0)
	}
	return b
}

var errWitness = errors.New("cuventransport: not a witness answer")

// ParseWitnessAnswer parses a witness answer's body: exactly WitnessBodySize bytes, the magic, version 1, a known
// status, the nonce, then zeros.
func ParseWitnessAnswer(body []byte) (WitnessAnswer, error) {
	var a WitnessAnswer
	if len(body) != WitnessBodySize || string(body[:len(witnessMagic)]) != witnessMagic {
		return a, errWitness
	}
	rest := body[len(witnessMagic):]
	if rest[0] != witnessVersion || rest[1] != WitnessOutside && rest[1] != WitnessInside {
		return a, errWitness
	}
	a.Status = rest[1]
	copy(a.Nonce[:], rest[2:2+WitnessNonceSize])
	for _, c := range rest[2+WitnessNonceSize:] {
		if c != 0 {
			return a, errWitness
		}
	}
	return a, nil
}

// WitnessQuery returns the query of a witness request carrying nonce.
func WitnessQuery(nonce [WitnessNonceSize]byte) string { return "n=" + hex.EncodeToString(nonce[:]) }

// parseWitnessQuery parses "n=<32 lowercase hex digits>" and nothing else.
func parseWitnessQuery(query string) ([WitnessNonceSize]byte, bool) {
	var nonce [WitnessNonceSize]byte
	if len(query) != 2+2*WitnessNonceSize || query[:2] != "n=" {
		return nonce, false
	}
	for _, c := range query[2:] {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return nonce, false
		}
	}
	_, err := hex.Decode(nonce[:], []byte(query[2:]))
	return nonce, err == nil
}

// witnessOutside reports whether a request from remote (r.RemoteAddr) came from outside the tunnel: a public
// unicast address. Unparsable addresses count as inside (never a false "outside").
func witnessOutside(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || cgnat.Contains(addr) {
		return false
	}
	return true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// witness answers an authorized witness request (speed.go has checked the route and the authorization and entered
// the key's quota).
func (s *speedService) witness(w http.ResponseWriter, r *http.Request, start time.Time) {
	nonce, ok := parseWitnessQuery(r.URL.RawQuery)
	if !ok {
		s.refuse(w, start, http.StatusBadRequest, 0)
		return
	}
	status := WitnessInside
	if witnessOutside(r.RemoteAddr) {
		status = WitnessOutside
	}
	body := AppendWitnessAnswer(make([]byte, 0, WitnessBodySize), WitnessAnswer{Status: status, Nonce: nonce})
	s.header(w, start)
	w.Header().Set("Content-Length", "256")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
