package cuvenpayload

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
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
	if got != p {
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
	// "r" is an enroll key only.
	wgText := wrap(object(append(goldenFields(t), field{"r", quoted(valid)})))
	if _, err := Decode(wgText); err == nil || !strings.Contains(err.Error(), `"r" is not allowed`) {
		t.Fatalf("a wg payload with r: %v", err)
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
