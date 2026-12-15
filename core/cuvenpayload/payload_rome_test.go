package cuvenpayload

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// romeLink returns the text of a valid Rome link; mutate may change the link first.
func romeLink(t testing.TB, mutate func(*rome.Link)) string {
	t.Helper()
	l := rome.Link{Name: "home", Hosts: []netip.Addr{netip.MustParseAddr("203.0.113.10")}, Port: 443, SNI: "relay.example.com"}
	for i := range l.KeyID {
		l.KeyID[i] = byte(0xa0 + i)
	}
	for i := range l.Seed {
		l.Seed[i] = byte(1 + i)
	}
	if mutate != nil {
		mutate(&l)
	}
	text, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestEnrollRomeLinkValid(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	p := golden
	p.RomeLink = romeLink(t, nil)
	text, err := EncodeEnroll(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeEnroll(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("round trip changed the payload:\n got %#v\nwant %#v", got, p)
	}
	any, err := DecodeAny(text)
	if err != nil || any.(EnrollPayload).RomeLink != p.RomeLink {
		t.Fatalf("DecodeAny: %v", err)
	}
	// "r" is the last key, after the keys of a code without Rome.
	data, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, Prefix))
	if !bytes.HasSuffix(data, []byte(`,"r":"`+p.RomeLink+`"}`)) {
		t.Fatalf("encoding does not end with r: %s", data)
	}
}

func TestWireGuardRomeLink(t *testing.T) {
	line, golden, _ := readGolden(t)
	if got, err := Decode(line); err != nil || got.RomeLink != "" {
		t.Fatalf("golden wg payload: %v", err)
	}
	p := golden
	p.RomeLink = romeLink(t, nil)
	text, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(text)
	if err != nil || got.RomeLink != p.RomeLink {
		t.Fatalf("round trip: %v", err)
	}
	if any, err := DecodeAny(text); err != nil || any.(Payload).RomeLink != p.RomeLink {
		t.Fatalf("DecodeAny: %v", err)
	}
	p.RomeLink = p.RomeLink[:len(p.RomeLink)-2]
	if _, err := Encode(p); err == nil {
		t.Fatal("Encode accepted an invalid link")
	}
	p.RomeLink = romeLink(t, nil)
	if text := fmt.Sprintf("%v %#v", p, p); strings.Contains(text, strings.TrimPrefix(p.RomeLink, rome.LinkPrefix)[:16]) {
		t.Fatalf("formatting exposes the Rome link: %s", text)
	}
}

func TestEnrollRomeLinkAbsent(t *testing.T) {
	line, golden, _ := readEnrollGolden(t)
	got, err := DecodeEnroll(line)
	if err != nil || got.RomeLink != "" {
		t.Fatalf("golden code: %v, RomeLink %q", err, got.RomeLink)
	}
	if text, err := EncodeEnroll(golden); err != nil || text != line {
		t.Fatalf("a code without Rome changed its encoding: %v", err)
	}
}

func TestEnrollRomeLinkInvalid(t *testing.T) {
	_, golden, compact := readEnrollGolden(t)
	base := objectFields(t, compact)
	valid := romeLink(t, nil)
	body := strings.TrimPrefix(valid, rome.LinkPrefix)
	for name, raw := range map[string]string{
		"empty":         `""`,
		"number":        `1`,
		"array":         `["` + valid + `"]`,
		"no prefix":     quoted(body),
		"wrong prefix":  quoted(Prefix + body),
		"lowercase":     quoted("rome1:" + body),
		"padded":        quoted(valid + "="),
		"truncated":     quoted(valid[:len(valid)-4]),
		"space":         quoted(valid + " "),
		"newline":       quoted(valid + "\n"),
		"not base64url": quoted(rome.LinkPrefix + "!" + body[1:]),
		"not a link":    quoted(rome.LinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"t":"rome"}`))),
	} {
		text := wrap(object(append(append([]field(nil), base...), field{"r", raw})))
		_, err := DecodeEnroll(text)
		var fieldErr *FieldError
		if !errors.As(err, &fieldErr) || fieldErr.Key != "r" {
			t.Fatalf("%s: got %v, want an error for \"r\"", name, err)
		}
		if strings.Contains(err.Error(), body[:16]) {
			t.Fatalf("%s: error exposes the link: %v", name, err)
		}
		p := golden
		p.RomeLink = strings.Trim(raw, `"`)
		if raw == "1" || raw[0] == '[' {
			continue
		}
		if _, err := EncodeEnroll(p); err == nil && p.RomeLink != "" {
			t.Fatalf("%s: EncodeEnroll accepted an invalid link", name)
		}
	}
	// The wg kind validates "r" the same way.
	for _, raw := range []string{`""`, quoted(body), quoted(valid[:len(valid)-4])} {
		_, err := Decode(wrap(object(append(goldenFields(t), field{"r", raw}))))
		var fieldErr *FieldError
		if !errors.As(err, &fieldErr) || fieldErr.Key != "r" {
			t.Fatalf("wg %s: got %v, want an error for \"r\"", raw[:min(len(raw), 8)], err)
		}
	}
	// A duplicate "r" is refused like any other key.
	dup := wrap(object(append(append([]field(nil), base...), field{"r", quoted(valid)}, field{"r", quoted(valid)})))
	if _, err := DecodeEnroll(dup); err == nil {
		t.Fatal("accepted a duplicate r")
	}
}

// The largest 2-in-1 code a server writes (cuvenctl: a 24-character code
// name, IPv6, port 65535, the longest DNS name, one host per link) must fit
// MaxLength; a larger one is refused by the encoder and the decoder.
func TestEnrollRomeLinkSize(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	longName := strings.Repeat(strings.Repeat("a", 62)+".", 5)[:253]
	longName = longName[:252] + "z"
	largest := golden
	largest.Name = strings.Repeat("n", 24)
	largest.Host = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
	largest.Port = 65535
	largest.ServerName = longName
	largest.CertificatePin = ""
	largest.RomeLink = romeLink(t, func(l *rome.Link) {
		l.Name = largest.Name
		l.Hosts = []netip.Addr{netip.MustParseAddr(largest.Host)}
		l.Port = 65535
		l.SNI = longName
	})
	text, err := EncodeEnroll(largest)
	if err != nil {
		t.Fatalf("the largest 2-in-1 code: %v", err)
	}
	if _, err := DecodeEnroll(text); err != nil {
		t.Fatal(err)
	}
	t.Logf("largest 2-in-1 code: %d of %d bytes", len(text), MaxLength)
	// A pinned bare-IP server is the common case: it must stay well inside.
	pinned := golden
	pinned.Name, pinned.ServerName = strings.Repeat("n", 24), ""
	pinned.RomeLink = romeLink(t, func(l *rome.Link) { l.SNI, l.Pin = "", bytes.Repeat([]byte{0x6f}, 32) })
	if text, err := EncodeEnroll(pinned); err != nil || len(text) > 1000 {
		t.Fatalf("a pinned 2-in-1 code: %d bytes, %v", len(text), err)
	}

	// Oversize: a link with eight IPv6 hosts and the longest names is valid on
	// its own but does not fit the code.
	oversize := largest
	oversize.RomeLink = romeLink(t, func(l *rome.Link) {
		l.Name = strings.Repeat("长", 64)
		l.Hosts = nil
		for i := range 8 {
			l.Hosts = append(l.Hosts, netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:fff%d", i)))
		}
		l.SNI = longName
		l.Pin = bytes.Repeat([]byte{0x6f}, 32)
		l.ServerKey = bytes.Repeat([]byte{9}, rome.PublicKeySize)
	})
	if _, err := rome.ParseLink(oversize.RomeLink); err != nil {
		t.Fatalf("the oversize link itself: %v", err)
	}
	if _, err := EncodeEnroll(oversize); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("EncodeEnroll of an oversize code: %v", err)
	}
	data := []byte(`{"v":1,"t":"enroll","h":"` + oversize.Host + `","p":65535,"sni":"` + longName + `","k":"` +
		oversize.CodeSecret + `","pk":"` + oversize.PeerPublicKey + `","r":"` + oversize.RomeLink + `"}`)
	if text := Prefix + base64.RawURLEncoding.EncodeToString(data); len(text) <= MaxLength {
		t.Fatalf("oversize text has only %d bytes", len(text))
	} else if _, err := DecodeEnroll(text); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("DecodeEnroll of an oversize code: %v", err)
	}
}

func TestEnrollFormattingRedactsRomeLink(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	golden.RomeLink = romeLink(t, nil)
	body := strings.TrimPrefix(golden.RomeLink, rome.LinkPrefix)
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", golden, golden, golden, golden)} {
		if strings.Contains(text, body[:16]) {
			t.Fatalf("formatting exposes the Rome link: %s", text)
		}
	}
}

// TestRomeLinkWorstCase builds both kinds with every field at its largest
// (n 32, the longest SNI and a pin, IPv6, port 65535; a Rome link with 64
// CJK characters, 8 IPv6 hosts, SNI, pin and server key). A text within
// MaxLength must encode and decode; a longer one must be refused cleanly by
// the encoder and the decoder. It logs the sizes.
func TestRomeLinkWorstCase(t *testing.T) {
	longName := strings.Repeat(strings.Repeat("a", 62)+".", 5)[:252] + "z"
	_, enroll, _ := readEnrollGolden(t)
	_, wg, _ := readGolden(t)
	for _, hosts := range []int{1, 8} {
		link := romeLink(t, func(l *rome.Link) {
			l.Name = strings.Repeat("长", 64)
			l.Hosts = nil
			for i := range hosts {
				l.Hosts = append(l.Hosts, netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:fff%d", i)))
			}
			l.Port, l.SNI, l.Pin = 65535, longName, bytes.Repeat([]byte{0x6f}, 32)
			l.ServerKey = bytes.Repeat([]byte{9}, rome.PublicKeySize)
			l.Carriers = rome.CarrierQUIC
		})
		e := enroll
		e.Name, e.Host, e.Port, e.ServerName, e.RomeLink = strings.Repeat("n", 32), "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", 65535, longName, link
		w := wg
		w.Name, w.Host, w.Port, w.ServerName, w.RomeLink = e.Name, e.Host, 65535, longName, link
		for kind, object := range map[string]any{"enroll": e, "wg": w} {
			data, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			full := Prefix + base64.RawURLEncoding.EncodeToString(data)
			var text string
			if kind == "enroll" {
				text, err = EncodeEnroll(e)
			} else {
				text, err = Encode(w)
			}
			t.Logf("%s, Rome link with %d host(s): %d bytes (link %d), MaxLength %d", kind, hosts, len(full), len(link), MaxLength)
			if len(full) <= MaxLength {
				if err != nil || text != full {
					t.Fatalf("%s: a code within MaxLength: %v", kind, err)
				}
				if _, err := DecodeAny(text); err != nil {
					t.Fatalf("%s: %v", kind, err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "longer than") || strings.Contains(err.Error(), "ROME1") {
				t.Fatalf("%s: Encode of %d bytes: %v", kind, len(full), err)
			}
			if _, err := DecodeAny(full); err == nil || !strings.Contains(err.Error(), "longer than") {
				t.Fatalf("%s: DecodeAny of %d bytes: %v", kind, len(full), err)
			}
		}
	}
}
