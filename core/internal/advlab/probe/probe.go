//go:build advlab

// Package probe is DESIGN14 X0's active-probe suite inside the Adversary Lab (build tag advlab, never linked into
// the Network Extension). It sends what a censor's prober sends to a suspected relay (idle connections, garbage,
// TLS hellos of many shapes, replayed and corrupted first flights, HTTP requests without authentication, QUIC
// version negotiation and garbage) and writes down the deterministic part of each answer as a transcript. Two
// servers are told apart by a prober exactly where their transcripts differ: Diff lists those fields, so a relay
// can be compared with the plain server it means to look like.
//
// It stands alone until WP-LAB's trace package lands.
package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"time"
)

// Target is a server to probe: TCP and UDP addresses (usually the same port) and the name it serves.
type Target struct {
	TCP, UDP   string
	ServerName string
	// Timeout bounds each probe's wait for an answer (default 1 s). Probes that measure how long a server
	// waits are not in the default suite: their answer is a duration, not a deterministic field.
	Timeout time.Duration
}

// dialBudget bounds a probe that expects a handshake or a response: it only runs out when the server never
// answers, so it is long enough for a loaded machine.
const dialBudget = 5 * time.Second

func (t Target) timeout() time.Duration {
	if t.Timeout > 0 {
		return t.Timeout
	}
	return time.Second
}

// Transcript is the deterministic part of one probe's answer, field by field.
type Transcript map[string]string

// Probe is one probe.
type Probe struct {
	Name string
	Run  func(ctx context.Context, t Target) Transcript
}

// Results maps probe names to transcripts.
type Results map[string]Transcript

// Run runs every probe of suite against t, one after another.
func Run(ctx context.Context, t Target, suite []Probe) Results {
	out := Results{}
	for _, p := range suite {
		out[p.Name] = p.Run(ctx, t)
	}
	return out
}

// Diff lists every field where a and b differ, as "probe field: a | b", sorted.
func Diff(a, b Results) []string {
	var out []string
	names := slices.Sorted(maps.Keys(a))
	for name := range b {
		if _, ok := a[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		ta, tb := a[name], b[name]
		fields := slices.Sorted(maps.Keys(ta))
		for f := range tb {
			if _, ok := ta[f]; !ok {
				fields = append(fields, f)
			}
		}
		slices.Sort(fields)
		for _, f := range slices.Compact(fields) {
			if ta[f] != tb[f] {
				out = append(out, fmt.Sprintf("%s %s: %q | %q", name, f, ta[f], tb[f]))
			}
		}
	}
	return out
}

// answer classifies the first bytes a server sends back on a TCP connection, or how the connection ended.
func answer(b []byte, err error) string {
	switch {
	case len(b) >= 7 && b[0] == 0x15 && b[1] == 3:
		return fmt.Sprintf("tls-alert level %d description %d", b[5], b[6])
	case len(b) >= 6 && b[0] == 0x16 && b[1] == 3:
		return fmt.Sprintf("tls-handshake type %d", b[5])
	case len(b) >= 5 && b[0] == 0x16 && b[1] == 3:
		return "tls-handshake"
	case len(b) >= 9 && string(b[:5]) == "HTTP/":
		line, _, _ := strings.Cut(string(b), "\r\n")
		return "http " + line
	case len(b) > 0:
		return fmt.Sprintf("bytes %d", len(b))
	}
	return ending(err)
}

// ending names how a read ended.
func ending(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "open"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "reset"):
		return "reset"
	}
	return "error"
}

// readAnswer reads what a server sends within d (up to 16 KiB), stopping at the first TLS record header or the end
// of an HTTP header block.
func readAnswer(c net.Conn, d time.Duration) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(d))
	var out []byte
	buf := make([]byte, 4096)
	for len(out) < 16<<10 {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out, err
		}
		if len(out) >= 5 && (out[0] == 0x15 || out[0] == 0x16) {
			return out, nil
		}
		if strings.Contains(string(out), "\r\n\r\n") {
			return out, nil
		}
	}
	return out, nil
}

func digest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:8])
}

// tlsState writes down a completed TLS handshake.
func tlsState(s tls.ConnectionState) Transcript {
	tr := Transcript{
		"version": tls.VersionName(s.Version),
		"cipher":  tls.CipherSuiteName(s.CipherSuite),
		"alpn":    s.NegotiatedProtocol,
		"resumed": fmt.Sprint(s.DidResume),
	}
	if len(s.PeerCertificates) > 0 {
		tr["leaf"] = digest(s.PeerCertificates[0].Raw)
		tr["chain"] = fmt.Sprint(len(s.PeerCertificates))
		maps.Copy(tr, LeafParameters(s.PeerCertificates[0]))
	}
	return tr
}

// LeafParameters are the leaf certificate's parameters a prober reads at a glance (DESIGN19 PROBE-2): what its subject
// CN is (none, an IP address, a DNS name, localhost), which kinds of names it has, its validity in days, its key, key
// usage, extended key usage, basic constraints and serial length. Values, not the certificate's bytes, so two
// certificates made the same way compare equal.
func LeafParameters(c *x509.Certificate) Transcript {
	cn := "none"
	switch name := c.Subject.CommonName; {
	case name == "":
	case strings.EqualFold(name, "localhost"):
		cn = "localhost"
	case net.ParseIP(name) != nil:
		cn = "ip"
	default:
		cn = "dns"
	}
	var san []string
	if len(c.DNSNames) > 0 {
		san = append(san, "dns")
	}
	if len(c.IPAddresses) > 0 {
		san = append(san, "ip")
	}
	if len(c.EmailAddresses)+len(c.URIs) > 0 {
		san = append(san, "other")
	}
	key := fmt.Sprintf("%v", c.PublicKeyAlgorithm)
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		key += "-" + k.Curve.Params().Name
	}
	var eku []string
	for _, u := range c.ExtKeyUsage {
		eku = append(eku, fmt.Sprint(int(u)))
	}
	return Transcript{
		"leaf.cn":          cn,
		"leaf.san":         strings.Join(san, ","),
		"leaf.days":        fmt.Sprint(int(c.NotAfter.Sub(c.NotBefore).Hours() / 24)),
		"leaf.key":         key,
		"leaf.ku":          fmt.Sprintf("%#x", int(c.KeyUsage)),
		"leaf.eku":         strings.Join(eku, ","),
		"leaf.ca":          fmt.Sprintf("%v/%v", c.BasicConstraintsValid, c.IsCA),
		"leaf.serial_bits": fmt.Sprint(c.SerialNumber.BitLen()),
		"leaf.self_signed": fmt.Sprint(bytes.Equal(c.RawIssuer, c.RawSubject)),
	}
}

// tlsError names a failed handshake by the alert the server sent, or how it ended.
func tlsError(err error) string {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return "alert " + alert.Error()
	}
	if s := err.Error(); strings.Contains(s, "remote error") {
		return s[strings.Index(s, "remote error"):]
	}
	return ending(err)
}
