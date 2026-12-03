package main

import (
	"bytes"
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

func writeTestKey(t *testing.T) (string, []byte) {
	t.Helper()
	der := bytes.Repeat([]byte{0x5a}, 48)
	path := filepath.Join(t.TempDir(), "key.pem")
	pemData := "-----BEGIN PRIVATE KEY-----\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(path, []byte(pemData), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, der
}

func parseHop(t *testing.T, https bool, args ...string) (cuventransport.Negotiation, error) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("tls-key", "", "")
	fs.Bool("bbr", false, "")
	set := registerExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return cuventransport.Negotiation{}, err
	}
	return set.apply(https)
}

// TestHopExtension: off by default; with a prefix or a port range (and -https3, -tls-key) the relay offers hop and
// grants it with today's secret from the TLS key, the day, the /64 and the range, and nothing to a session not
// granted hop.
func TestHopExtension(t *testing.T) {
	key, der := writeTestKey(t)
	n, err := parseHop(t, true, "-tls-key", key)
	if err != nil || n.Offer.Has(cuventransport.NegHop) {
		t.Fatalf("off by default: %v, %v", n.Offer, err)
	}
	n, err = parseHop(t, true, "-tls-key", key, "-hop-prefix", "2001:db8:1:2::/64", "-hop-ports", "20000-20999")
	if err != nil || !n.Offer.Has(cuventransport.NegHop) || n.Extras == nil {
		t.Fatalf("on: %v, %v", n.Offer, err)
	}
	now := time.Now()
	e := n.Extras(cuventransport.NegSetOf(cuventransport.NegHop))
	want := netpath.HopSecret(der, now)
	if !bytes.Equal(e.HopSecret[:], want) || e.HopEpoch != uint32(now.Unix()/86400) ||
		e.V6Prefix != netip.MustParsePrefix("2001:db8:1:2::/64") || e.HopPorts != (cuventransport.PortRange{First: 20000, Last: 20999}) {
		t.Fatalf("extras %+v", e)
	}
	if h := e.Header(); !strings.Contains(h, "hs=") || !strings.Contains(h, "v6p=") || !strings.Contains(h, "hr=") {
		t.Fatalf("header %q", h)
	}
	if e := n.Extras(0); e.HopSecret != ([cuventransport.HopSecretSize]byte{}) || e.V6Prefix.IsValid() {
		t.Fatalf("not granted: %+v", e)
	}
	bad := map[string][]string{
		"no -tls-key":    {"-hop-ports", "20000-20999"},
		"v4 prefix":      {"-tls-key", key, "-hop-prefix", "192.0.2.0/24"},
		"/48":            {"-tls-key", key, "-hop-prefix", "2001:db8::/48"},
		"unmasked":       {"-tls-key", key, "-hop-prefix", "2001:db8::1/64"},
		"reversed ports": {"-tls-key", key, "-hop-ports", "21000-20000"},
		"privileged":     {"-tls-key", key, "-hop-ports", "80-90"},
		"not a range":    {"-tls-key", key, "-hop-ports", "20000"},
		"unreadable key": {"-tls-key", filepath.Join(t.TempDir(), "missing"), "-hop-ports", "20000-20999"},
	}
	for name, args := range bad {
		if _, err := parseHop(t, true, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseHop(t, false, "-tls-key", key, "-hop-ports", "20000-20999"); err == nil {
		t.Fatal("hop without -https3 accepted")
	}
}

// TestHopSecretChangesDaily: the advertised secret and epoch follow the UTC day.
func TestHopSecretChangesDaily(t *testing.T) {
	_, der := writeTestKey(t)
	c := &hopConfig{key: der}
	day1 := time.Date(2026, 12, 3, 23, 59, 0, 0, time.UTC)
	var a, b cuventransport.RelayExtras
	c.extras(&a, day1)
	c.extras(&b, day1.Add(2*time.Minute))
	if a.HopSecret == b.HopSecret || b.HopEpoch != a.HopEpoch+1 {
		t.Fatalf("day change: epochs %d %d, same secret %v", a.HopEpoch, b.HopEpoch, a.HopSecret == b.HopSecret)
	}
}
