package rome

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testLink() Link {
	l := Link{Name: "测试 Rome", Hosts: []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")},
		Port: 443, SNI: "example.com", Pin: bytes.Repeat([]byte{0xab}, 32)}
	for i := range l.KeyID {
		l.KeyID[i] = byte(i)
	}
	for i := range l.Seed {
		l.Seed[i] = byte(100 + i)
	}
	return l
}

func TestLinkRoundTrip(t *testing.T) {
	l := testLink()
	text, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, LinkPrefix) || len(text) > MaxLinkLength {
		t.Fatalf("bad text %q", text)
	}
	got, err := ParseLink(text)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != l.Name || got.Port != l.Port || got.SNI != l.SNI || !bytes.Equal(got.Pin, l.Pin) ||
		got.KeyID != l.KeyID || got.Seed != l.Seed || len(got.Hosts) != 2 || got.Hosts[1] != l.Hosts[1] {
		t.Fatalf("round trip changed the link: %v", got)
	}
	if strings.Contains(got.String(), base64.RawURLEncoding.EncodeToString(l.Seed[:])) {
		t.Fatal("String prints the seed")
	}
}

func encodeRaw(t *testing.T, raw string) string {
	t.Helper()
	return LinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func TestLinkRejects(t *testing.T) {
	l := testLink()
	text, _ := l.Encode()
	body, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, LinkPrefix))
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(map[string]any)) string {
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		f(c)
		b, _ := json.Marshal(c)
		return encodeRaw(t, string(b))
	}
	cases := map[string]string{
		"duplicate key":   encodeRaw(t, strings.Replace(string(body), `"v":1`, `"v":1,"v":1`, 1)),
		"unknown key":     mutate(func(c map[string]any) { c["x"] = 1 }),
		"missing u":       mutate(func(c map[string]any) { delete(c, "u") }),
		"wrong type":      mutate(func(c map[string]any) { c["p"] = "443" }),
		"bad version":     mutate(func(c map[string]any) { c["v"] = 2 }),
		"bad kind":        mutate(func(c map[string]any) { c["t"] = "wg" }),
		"hostname host":   mutate(func(c map[string]any) { c["h"] = []string{"example.com"} }),
		"no hosts":        mutate(func(c map[string]any) { c["h"] = []string{} }),
		"short key":       mutate(func(c map[string]any) { c["k"] = "AAAA" }),
		"no sni, no pin":  mutate(func(c map[string]any) { delete(c, "sni"); delete(c, "pin") }),
		"upper pin":       mutate(func(c map[string]any) { c["pin"] = strings.Repeat("AB", 32) }),
		"c zero":          mutate(func(c map[string]any) { c["c"] = 0 }),
		"null name":       mutate(func(c map[string]any) { c["n"] = nil }),
		"no prefix":       strings.TrimPrefix(text, LinkPrefix),
		"padded base64":   text + "=",
		"trailing object": encodeRaw(t, string(body)+"{}"),
	}
	for name, text := range cases {
		if _, err := ParseLink(text); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v, want ErrInvalid", name, err)
		}
	}
}

// fakeExporter derives exporter output from a per-connection secret, like TLS does.
func fakeExporter(conn string) Exporter {
	return func(label string, context []byte, length int) ([]byte, error) {
		h := sha256.New()
		h.Write([]byte(conn))
		h.Write([]byte{0})
		h.Write([]byte(label))
		h.Write([]byte{0})
		h.Write(context)
		return h.Sum(nil)[:length], nil
	}
}

func TestKeyAuthorization(t *testing.T) {
	l := testLink()
	key := l.PrivateKey()
	public := key.Public().(ed25519.PublicKey)
	a, err := KeyAuthorization(key, l.KeyID, fakeExporter("conn-1"), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAuthorization(a.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Type != AuthKey || parsed.KeyID != l.KeyID {
		t.Fatalf("parsed %+v", parsed)
	}
	if !VerifyKey(&parsed, public, fakeExporter("conn-1"), "example.com:443") {
		t.Fatal("a valid authorization does not verify")
	}
	if VerifyKey(&parsed, public, fakeExporter("conn-2"), "example.com:443") {
		t.Fatal("an authorization verifies on another connection")
	}
	if VerifyKey(&parsed, public, fakeExporter("conn-1"), "example.org:443") {
		t.Fatal("an authorization verifies for another authority")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	if VerifyKey(&parsed, other, fakeExporter("conn-1"), "example.com:443") {
		t.Fatal("an authorization verifies with another key")
	}
	if len(a.String()) != len("Bearer ")+108 {
		t.Fatalf("type 1 value has length %d", len(a.String()))
	}
}

func TestTicketAuthorization(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	sealer := NewTicketSealer(func() time.Time { return now })
	tk := Ticket{Issued: now, Expires: now.Add(time.Hour)}
	tk.ID[0], tk.KeyID[0], tk.SessionID[0], tk.Secret[0] = 1, 2, 3, 4
	sealed, err := sealer.Seal(&tk)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealedTicketSize {
		t.Fatalf("sealed ticket is %d bytes", len(sealed))
	}
	for _, early := range []bool{false, true} {
		var export Exporter
		if !early {
			export = fakeExporter("conn-1")
		}
		a, err := TicketAuthorization(sealed, tk.Secret[:], early, export, "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseAuthorization(a.String())
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Early() != early {
			t.Fatalf("early flag lost")
		}
		opened, err := sealer.Open(parsed.Ticket)
		if err != nil {
			t.Fatal(err)
		}
		if opened.ID != tk.ID || opened.KeyID != tk.KeyID || opened.SessionID != tk.SessionID || opened.Secret != tk.Secret {
			t.Fatalf("opened %+v", opened)
		}
		if !VerifyTicketTag(&parsed, opened.Secret[:], export, "example.com:443") {
			t.Fatal("a valid ticket tag does not verify")
		}
		if VerifyTicketTag(&parsed, opened.Secret[:], export, "example.org:443") {
			t.Fatal("a ticket tag verifies for another authority")
		}
		if !early && VerifyTicketTag(&parsed, opened.Secret[:], fakeExporter("conn-2"), "example.com:443") {
			t.Fatal("a 1-RTT ticket tag verifies on another connection")
		}
	}
	// Another sealer (a restarted server) opens nothing; an expired ticket does not open.
	if _, err := NewTicketSealer(func() time.Time { return now }).Open(sealed); err == nil {
		t.Fatal("another sealer opens the ticket")
	}
	now = now.Add(2 * time.Hour)
	if _, err := sealer.Open(sealed); err == nil {
		t.Fatal("an expired ticket opens")
	}
	// Tampering is detected.
	now = now.Add(-2 * time.Hour)
	sealed[len(sealed)-1] ^= 1
	if _, err := sealer.Open(sealed); err == nil {
		t.Fatal("a tampered ticket opens")
	}
}

func TestTicketKeysExpire(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	sealer := NewTicketSealer(func() time.Time { return now })
	tk := Ticket{Issued: now, Expires: now.Add(10 * 24 * time.Hour)}
	sealed, err := sealer.Seal(&tk)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := sealer.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Expires.Sub(opened.Issued) != MaxTicketLifetime {
		t.Fatalf("lifetime not clamped: %v", opened.Expires.Sub(opened.Issued))
	}
	now = now.Add(MaxTicketLifetime + 2*TicketEpoch)
	if _, err := sealer.Open(sealed); err == nil {
		t.Fatal("a ticket opens after its key's retention")
	}
	sealer.mu.Lock()
	keys := len(sealer.raw)
	sealer.mu.Unlock()
	if keys != 0 {
		t.Fatalf("%d old ticket keys kept", keys)
	}
}

func TestUsedTickets(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	u := NewUsedTickets(2, func() time.Time { return now })
	a, b, c := [16]byte{1}, [16]byte{2}, [16]byte{3}
	if !u.Use(a, now.Add(time.Hour)) || u.Use(a, now.Add(time.Hour)) {
		t.Fatal("a ticket was not single-use")
	}
	if !u.Use(b, now.Add(time.Minute)) || u.Use(c, now.Add(time.Hour)) {
		t.Fatal("a full register accepted a new ticket")
	}
	now = now.Add(2 * time.Minute) // b expires; c fits now
	if !u.Use(c, now.Add(time.Hour)) || u.Use(a, now.Add(time.Hour)) {
		t.Fatal("expiry did not make room, or a live entry was dropped")
	}
}

func TestAuthorizationRejects(t *testing.T) {
	for _, v := range []string{"", "Bearer", "Bearer ", "Basic abc", "Bearer AQ", "Bearer Aw", "Bearer " + strings.Repeat("A", 2000),
		"Bearer " + base64.RawURLEncoding.EncodeToString(append([]byte{2, 2, 0, 1, 9}, make([]byte, 32)...))} {
		if _, err := ParseAuthorization(v); err == nil {
			t.Errorf("%q parsed", v)
		}
	}
}

func TestCapsules(t *testing.T) {
	var b []byte
	b = AppendSettings(b, Settings{SettingMaxFlows: 96, SettingResumeGraceMS: 30000, SettingEarlyData: 1})
	b = AppendTicket(b, &TicketCapsule{Secret: [32]byte{9}, Lifetime: 604800, Ticket: []byte("sealed")})
	b = AppendFlowAcks(b, []FlowAck{{FlowID: 3, Received: 1 << 20}, {FlowID: 5, Received: 7}})
	b = AppendCC(b, CC{Mode: ModeTurbo, Rate: 2_500_000})
	b = AppendPing(b, CapsulePing, 42, []byte("pad"))
	b = AppendGoAway(b, GoAwayReplaced, 0)
	b = AppendUDPOpen(b, UDPOpen{FlowID: 7, Flags: UDPResumable, Authority: "[2001:db8::1]:53"})
	b = AppendUDPStatus(b, UDPStatus{FlowID: 7, Status: 502, Error: UDPErrDNS})
	b = AppendUDPClose(b, 7)
	b = AppendCapsule(b, CapsuleDatagram, AppendDatagramPayload(nil, 7, []byte("dns query")))
	b = AppendCapsule(b, 0x1234, []byte("unknown"))
	r := NewCapsuleReader(bytes.NewReader(b))
	next := func(want uint64) []byte {
		t.Helper()
		typ, v, err := r.Next()
		if err != nil || typ != want {
			t.Fatalf("got %#x %v, want %#x", typ, err, want)
		}
		return append([]byte(nil), v...)
	}
	if s, err := ParseSettings(next(CapsuleSettings)); err != nil || s.Get(SettingMaxFlows, 0) != 96 || s.Get(SettingTurboMaxRate, 5) != 5 {
		t.Fatalf("settings %v %v", s, err)
	}
	if tc, err := ParseTicket(next(CapsuleTicket)); err != nil || tc.Lifetime != 604800 || string(tc.Ticket) != "sealed" || tc.Secret[0] != 9 {
		t.Fatalf("ticket %+v %v", tc, err)
	}
	if acks, err := ParseFlowAcks(next(CapsuleFlowAck)); err != nil || len(acks) != 2 || acks[0].Received != 1<<20 {
		t.Fatalf("acks %v %v", acks, err)
	}
	if cc, err := ParseCC(next(CapsuleCC)); err != nil || cc.Mode != ModeTurbo || cc.Rate != 2_500_000 {
		t.Fatalf("cc %+v %v", cc, err)
	}
	if id, err := ParsePing(next(CapsulePing)); err != nil || id != 42 {
		t.Fatalf("ping %d %v", id, err)
	}
	if reason, _, err := ParseGoAway(next(CapsuleGoAway)); err != nil || reason != GoAwayReplaced {
		t.Fatalf("goaway %d %v", reason, err)
	}
	if o, err := ParseUDPOpen(next(CapsuleUDPOpen)); err != nil || o.FlowID != 7 || o.Authority != "[2001:db8::1]:53" {
		t.Fatalf("udp open %+v %v", o, err)
	}
	if s, err := ParseUDPStatus(next(CapsuleUDPStatus)); err != nil || s.Status != 502 || s.Error != UDPErrDNS {
		t.Fatalf("udp status %+v %v", s, err)
	}
	if id, err := ParseUDPClose(next(CapsuleUDPClose)); err != nil || id != 7 {
		t.Fatalf("udp close %d %v", id, err)
	}
	if id, payload, err := ParseDatagramPayload(next(CapsuleDatagram)); err != nil || id != 7 || string(payload) != "dns query" {
		t.Fatalf("datagram %d %q %v", id, payload, err)
	}
	next(0x1234)
	if _, _, err := r.Next(); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
	// A truncated capsule is an error, not a clean end.
	if _, _, err := NewCapsuleReader(bytes.NewReader(b[:3])).Next(); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := ParseSettings([]byte{1, 2, 1, 3}); err == nil {
		t.Fatal("repeated setting accepted")
	}
	if _, err := ParseUDPOpen(AppendDatagramPayload(nil, 0, []byte("x:1"))); err == nil {
		t.Fatal("flow ID 0 accepted")
	}
}

func TestHeaders(t *testing.T) {
	for in, want := range map[string]FlowHeader{
		"1": {ID: 1}, "4294967295": {ID: MaxFlowID}, "7; o=1024": {ID: 7, Offset: 1024, Resume: true}, "7;o=0": {ID: 7, Resume: true},
	} {
		got, err := ParseFlowHeader(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "01", "4294967296", "-1", "7; x=1", "7; o=", "7; o=-1", "1 2"} {
		if _, err := ParseFlowHeader(in); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
	if s := (FlowHeader{ID: 9, Offset: 3, Resume: true}).String(); s != "9; o=3" {
		t.Errorf("String %q", s)
	}
	for range 50 {
		p := RandomPad(255)
		if len(p) > 255 || strings.Trim(p, padAlphabet) != "" {
			t.Fatalf("pad %q", p)
		}
	}
	if got := ProxyStatusError(ProxyStatus(ErrDNS)); got != ErrDNS {
		t.Errorf("proxy status %q", got)
	}
}

func TestAuthority(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM:443": "example.com:443", "1.2.3.4:53": "1.2.3.4:53", "[2001:db8::1]:8443": "[2001:db8::1]:8443",
		"localhost:80": "localhost:80", "example.com.:443": "example.com:443",
	} {
		a, err := ParseAuthority(in)
		if err != nil || a.String() != want {
			t.Errorf("%q: %v %v", in, a, err)
		}
	}
	for _, in := range []string{"", "example.com", ":443", "example.com:0", "example.com:65536", "2001:db8::1:443",
		"[1.2.3.4]:80", "[fe80::1%eth0]:80", "exa mple.com:80", "-a.com:80", "a..b:80", "example.com:08"} {
		if _, err := ParseAuthority(in); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}
