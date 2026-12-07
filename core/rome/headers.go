package rome

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/netip"
	"strconv"
	"strings"
)

// FlowHeader is a rome-flow value: a flow ID and, when resuming, the sender's received offset.
type FlowHeader struct {
	ID     uint64
	Offset uint64
	Resume bool // The value has "; o=".
}

// String returns the field value.
func (f FlowHeader) String() string {
	if f.Resume {
		return strconv.FormatUint(f.ID, 10) + "; o=" + strconv.FormatUint(f.Offset, 10)
	}
	return strconv.FormatUint(f.ID, 10)
}

var errHeader = fmt.Errorf("%w header", ErrInvalid)

// ParseFlowHeader decodes a rome-flow value: "<id>" or "<id>; o=<offset>", decimal, id 1 to MaxFlowID.
func ParseFlowHeader(value string) (FlowHeader, error) {
	var f FlowHeader
	id, rest, resume := strings.Cut(value, ";")
	n, err := parseDecimal(id, MaxFlowID)
	if err != nil || n == 0 {
		return f, errHeader
	}
	f.ID = n
	if resume {
		param, ok := strings.CutPrefix(strings.TrimLeft(rest, " "), "o=")
		if !ok {
			return FlowHeader{}, errHeader
		}
		if f.Offset, err = parseDecimal(param, 1<<62-1); err != nil {
			return FlowHeader{}, errHeader
		}
		f.Resume = true
	}
	return f, nil
}

func parseDecimal(s string, max uint64) (uint64, error) {
	if s == "" || len(s) > 20 || (len(s) > 1 && s[0] == '0') {
		return 0, errHeader
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, errHeader
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > max {
		return 0, errHeader
	}
	return n, nil
}

const padAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// RandomPad returns a rome-pad value of a uniformly random length between 0 and max (at most 255).
func RandomPad(max int) string {
	max = min(max, 255)
	if max <= 0 {
		return ""
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return ""
	}
	b := make([]byte, n.Int64())
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	for i := range b {
		b[i] = padAlphabet[int(b[i])%len(padAlphabet)]
	}
	return string(b)
}

// Proxy-Status error types (RFC 9209) used by Rome.
const (
	ErrRequest       = "http_request_error"
	ErrProhibited    = "destination_ip_prohibited"
	ErrTerminated    = "connection_terminated"
	ErrLimit         = "connection_limit_reached"
	ErrRefused       = "connection_refused"
	ErrUnavailable   = "destination_unavailable"
	ErrUnroutable    = "destination_ip_unroutable"
	ErrDNS           = "dns_error"
	ErrDNSTimeout    = "dns_timeout"
	ErrTimeout       = "connection_timeout"
	ErrProxyInternal = "proxy_internal_error"
)

// ProxyStatus returns a Proxy-Status value for an error type.
func ProxyStatus(errorType string) string { return ProxyName + "; error=" + errorType }

// ProxyStatusError returns the error type of a Proxy-Status value, or "".
func ProxyStatusError(value string) string {
	for part := range strings.SplitSeq(value, ";") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "error="); ok {
			return v
		}
	}
	return ""
}

// Authority is a parsed destination: a DNS name or an address, and a port.
type Authority struct {
	Host string     // A lowercase DNS name; empty when Addr is set.
	Addr netip.Addr // An address; invalid when Host is set.
	Port uint16
}

// String returns "host:port", with IPv6 in brackets.
func (a Authority) String() string {
	if a.Addr.IsValid() {
		return netip.AddrPortFrom(a.Addr, a.Port).String()
	}
	return a.Host + ":" + strconv.Itoa(int(a.Port))
}

// ParseAuthority decodes "host:port": a DNS name (case-insensitive, letters, digits, hyphens, at most 253 bytes; a
// single label is allowed), an IPv4 address or a bracketed IPv6 address without a zone, and a port 1–65535.
func ParseAuthority(s string) (Authority, error) {
	var a Authority
	i := strings.LastIndexByte(s, ':')
	if i <= 0 || len(s) > 262 {
		return a, errHeader
	}
	host, portText := s[:i], s[i+1:]
	port, err := parseDecimal(portText, 65535)
	if err != nil || port == 0 {
		return a, errHeader
	}
	a.Port = uint16(port)
	if strings.HasPrefix(host, "[") {
		inner, ok := strings.CutSuffix(host[1:], "]")
		addr, err := netip.ParseAddr(inner)
		if !ok || err != nil || !addr.Is6() || addr.Zone() != "" {
			return Authority{}, errHeader
		}
		a.Addr = addr
		return a, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			return Authority{}, errHeader // IPv6 must be bracketed
		}
		a.Addr = addr
		return a, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validHostName(host) {
		return Authority{}, errHeader
	}
	a.Host = host
	return a, nil
}

func validHostName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
