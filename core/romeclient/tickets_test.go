package romeclient

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

func ticketLink() rome.Link {
	l := rome.Link{Name: "home", Hosts: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		Port: 443, SNI: "cdn.example.com", Pin: bytes.Repeat([]byte{7}, 32)}
	l.KeyID[0], l.Seed[0] = 1, 9
	return l
}

func ticket(n byte, lifetime uint64) rome.TicketCapsule {
	return rome.TicketCapsule{Secret: [32]byte{n}, Lifetime: lifetime, Ticket: []byte{'t', n}}
}

func setClock(t *testing.T, now time.Time) *time.Time {
	saved := ticketNow
	clock := now
	ticketNow = func() time.Time { return clock }
	t.Cleanup(func() { ticketNow = saved })
	return &clock
}

// TestTicketStoreSingleUse: tickets are taken newest first and only once, at most two are kept, expired ones are
// never returned, and Forget drops everything.
func TestTicketStoreSingleUse(t *testing.T) {
	clock := setClock(t, time.Unix(1_800_000_000, 0))
	s := NewTicketStore(ticketLink())
	if _, ok := s.(*ticketStore); !ok {
		t.Fatalf("NewTicketStore returned %T, not W1's store", s)
	}
	for i := byte(1); i <= 3; i++ {
		s.Put(ticket(i, 3600))
	}
	s.Put(rome.TicketCapsule{Lifetime: 3600}) // no body: ignored
	s.Put(ticket(9, 0))                       // no lifetime: ignored
	for _, want := range []byte{3, 2} {
		got, _, ok := s.Take()
		if !ok || got.Secret[0] != want || !bytes.Equal(got.Ticket, []byte{'t', want}) {
			t.Fatalf("Take = %v %v, want ticket %d", got, ok, want)
		}
	}
	if _, _, ok := s.Take(); ok {
		t.Fatal("a ticket was taken twice, or the oldest beyond two was kept")
	}
	// A ticket put back unsent keeps its expiry (Take reports the remaining lifetime).
	s.Put(ticket(4, 60))
	*clock = clock.Add(40 * time.Second)
	back, _, ok := s.Take()
	if !ok || back.Lifetime != 20 {
		t.Fatalf("remaining lifetime %v %v", back, ok)
	}
	s.Put(*back)
	*clock = clock.Add(21 * time.Second)
	if _, _, ok := s.Take(); ok {
		t.Fatal("an expired ticket was taken")
	}
	s.Put(ticket(5, 60))
	s.Forget()
	if _, _, ok := s.Take(); ok || s.Export() != nil {
		t.Fatal("Forget kept state")
	}
}

// TestTicketStoreEarly: Take gives an EarlyState only when the server's EARLY_DATA was 1 and its HTTP/3 SETTINGS are
// remembered.
func TestTicketStoreEarly(t *testing.T) {
	setClock(t, time.Unix(1_800_000_000, 0))
	h3 := &http3.Settings{EnableDatagrams: true, EnableExtendedConnect: true, Other: map[uint64]uint64{0x33: 1}}
	for _, c := range []struct {
		settings rome.Settings
		h3       *http3.Settings
		early    bool
	}{
		{nil, nil, false},
		{rome.Settings{rome.SettingEarlyData: 1}, nil, false},
		{rome.Settings{rome.SettingEarlyData: 0}, h3, false},
		{rome.Settings{rome.SettingMaxFlows: 96}, h3, false},
		{rome.Settings{rome.SettingEarlyData: 1}, h3, true},
	} {
		s := NewTicketStore(ticketLink())
		s.Remember(c.settings, c.h3)
		s.Put(ticket(1, 3600))
		_, early, ok := s.Take()
		if !ok || (early != nil) != c.early {
			t.Fatalf("settings %v h3 %v: early %v", c.settings, c.h3 != nil, early)
		}
		if early != nil && (!early.Settings.EnableDatagrams || early.Settings.Other[0x33] != 1 || early.Settings == h3) {
			t.Fatalf("early settings %+v", early.Settings)
		}
	}
	// Without a ticket there is nothing to send 0-RTT with.
	s := NewTicketStore(ticketLink())
	s.Remember(rome.Settings{rome.SettingEarlyData: 1}, h3)
	if _, early, ok := s.Take(); ok || early != nil {
		t.Fatal("0-RTT without a ticket")
	}
}

// TestTicketStoreExportImport: an export restores tickets (single use across the restart), settings and the TLS
// sessions into a fresh store for the same link; another link, or a store that holds state, imports nothing.
func TestTicketStoreExportImport(t *testing.T) {
	clock := setClock(t, time.Unix(1_800_000_000, 0))
	link := ticketLink()
	s := NewTicketStore(link)
	if s.Export() != nil {
		t.Fatal("an empty store exports bytes")
	}
	s.Remember(rome.Settings{rome.SettingEarlyData: 1, rome.SettingMaxFlows: 96},
		&http3.Settings{EnableDatagrams: true, EnableExtendedConnect: true})
	s.Put(ticket(1, 3600))
	s.Put(ticket(2, 7200))
	resumeTLS(t, s.TLSCache())
	data := s.Export()
	if len(data) == 0 || len(data) > MaxTicketStoreExport {
		t.Fatalf("export of %d bytes", len(data))
	}
	if bytes.Contains(data, link.Seed[:]) {
		t.Fatal("the export holds the link's seed")
	}

	*clock = clock.Add(time.Hour + time.Second) // ticket 1 expired meanwhile
	fresh := NewTicketStore(link)
	if err := fresh.Import(data); err != nil {
		t.Fatal(err)
	}
	got, early, ok := fresh.Take()
	if !ok || got.Secret[0] != 2 || early == nil || !early.Settings.EnableExtendedConnect {
		t.Fatalf("imported Take = %v %v %v", got, early, ok)
	}
	if got.Lifetime == 0 || got.Lifetime > 3600 {
		t.Fatalf("imported lifetime %d", got.Lifetime)
	}
	if _, _, ok := fresh.Take(); ok {
		t.Fatal("an expired ticket was imported")
	}
	if fresh.(*ticketStore).tls.empty() {
		t.Fatal("the TLS session was not imported")
	}
	// The taken ticket is gone from the next export: single use across a restart.
	if again := NewTicketStore(link); again.Import(fresh.Export()) != nil {
		t.Fatal("re-import failed")
	} else if _, _, ok := again.Take(); ok {
		t.Fatal("a taken ticket came back through an export")
	}

	// A changed link (each bound field) imports nothing.
	for name, change := range map[string]func(*rome.Link){
		"hosts": func(l *rome.Link) { l.Hosts = l.Hosts[:1] },
		"port":  func(l *rome.Link) { l.Port = 8443 },
		"sni":   func(l *rome.Link) { l.SNI = "" },
		"pin":   func(l *rome.Link) { l.Pin = nil },
		"key":   func(l *rome.Link) { l.KeyID[0] = 2 },
	} {
		other := ticketLink()
		change(&other)
		o := NewTicketStore(other)
		if err := o.Import(data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, ok := o.Take(); ok || o.Export() != nil {
			t.Fatalf("%s: another link's export was imported", name)
		}
	}
	// The name and the seed are not bound (renaming a profile keeps its tickets).
	renamed := ticketLink()
	renamed.Name = "office"
	if r := NewTicketStore(renamed); r.Import(data) != nil || r.Export() == nil {
		t.Fatal("a renamed link lost its tickets")
	}

	// A store that already holds state keeps it (it is fresher).
	busy := NewTicketStore(link)
	busy.Put(ticket(7, 3600))
	if err := busy.Import(data); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := busy.Take(); got == nil || got.Secret[0] != 7 {
		t.Fatalf("Import into a non-empty store took %v", got)
	}
	if _, _, ok := busy.Take(); ok {
		t.Fatal("Import into a non-empty store added tickets")
	}
}

// TestTicketStoreMalformed: malformed or oversized input is an error and imports nothing.
func TestTicketStoreMalformed(t *testing.T) {
	setClock(t, time.Unix(1_800_000_000, 0))
	link := ticketLink()
	s := NewTicketStore(link)
	s.Remember(rome.Settings{rome.SettingEarlyData: 1}, &http3.Settings{})
	s.Put(ticket(1, 3600))
	good := s.Export()
	digest := linkDigest(link)
	header := append([]byte{ticketStoreFormat}, digest[:]...)
	record := func(kind byte, body []byte) []byte {
		return append(append(append([]byte(nil), header...), kind, byte(len(body)>>8), byte(len(body))), body...)
	}
	bad := map[string][]byte{
		"format":        append([]byte{2}, good[1:]...),
		"short":         good[:20],
		"truncated":     good[:len(good)-1],
		"trailing":      append(append([]byte(nil), good...), 1),
		"kind":          record(9, nil),
		"short ticket":  record(recordTicket, make([]byte, 40)),
		"long ticket":   record(recordTicket, make([]byte, 32+8+rome.MaxTicketSize+1)),
		"odd settings":  record(recordSettings, make([]byte, 15)),
		"dup settings":  record(recordSettings, make([]byte, 32)),
		"h3 flags":      record(recordH3Settings, []byte{4}),
		"tls fields":    record(recordTLS, []byte{0, 5, 1}),
		"tls trailing":  record(recordTLS, []byte{0, 0, 0, 0, 0, 0, 9}),
		"oversized":     append(append([]byte(nil), header...), make([]byte, MaxTicketStoreExport)...),
		"empty h3 body": record(recordH3Settings, nil),
	}
	for name, data := range bad {
		fresh := NewTicketStore(link)
		if err := fresh.Import(data); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if _, _, ok := fresh.Take(); ok || !fresh.(*ticketStore).empty() {
			t.Fatalf("%s: imported state", name)
		}
	}
	if err := NewTicketStore(link).Import(nil); err != nil {
		t.Fatal("nil input is not an error")
	}
	// A TLS session TLS cannot parse is skipped; the rest imports.
	withBadTLS := append(append([]byte(nil), good...), recordTLS, 0, 9, 0, 1, 'k', 0, 1, 'x', 0, 1, 'y')
	fresh := NewTicketStore(link)
	if err := fresh.Import(withBadTLS); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := fresh.Take(); !ok {
		t.Fatal("a bad TLS session dropped the ticket")
	}
}

// resumeTLS runs a TLS 1.3 handshake through cache so it holds one resumable session.
func resumeTLS(t *testing.T, cache tls.ClientSessionCache) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"cdn.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte{1}) // after the handshake and its session ticket
		c.Read(make([]byte, 1))
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	client := tls.Client(a, &tls.Config{ServerName: "cdn.example.com", InsecureSkipVerify: true,
		ClientSessionCache: cache, MinVersion: tls.VersionTLS13})
	if _, err := client.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("cdn.example.com"); !ok {
		t.Fatal("no session in the cache")
	}
}
