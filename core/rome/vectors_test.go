package rome

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// The test vectors of spec §14 live in testdata/ROME-v1-vectors.json. TestVectors computes every vector from the
// fixed inputs below and compares the result with the file byte for byte, so the published vectors are always what
// this package does. After a deliberate change of the wire format, regenerate the file with
//
//	go test ./rome -run TestVectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/ROME-v1-vectors.json from the code")

const vectorsFile = "testdata/ROME-v1-vectors.json"

type vectorFile struct {
	Description          []string           `json:"description"`
	Links                []linkVector       `json:"links"`
	InvalidLinks         []invalidVector    `json:"invalid_links"`
	KeyAuthorizations    []keyAuthVector    `json:"key_authorizations"`
	TicketAuthorizations []ticketAuthVector `json:"ticket_authorizations"`
	Capsules             []capsuleVector    `json:"capsules"`
	Datagrams            []datagramVector   `json:"datagrams"`
	FlowHeaders          flowHeaderVectors  `json:"rome_flow"`
	Authorities          authorityVectors   `json:"authorities"`
	ProxyStatus          []proxyStatusEntry `json:"proxy_status"`
}

type linkVector struct {
	Name      string   `json:"name"`
	N         string   `json:"n"`
	H         []string `json:"h"`
	P         int      `json:"p"`
	SNI       string   `json:"sni,omitempty"`
	Pin       string   `json:"pin_hex,omitempty"`
	KeyID     string   `json:"key_id_hex"`
	Seed      string   `json:"seed_hex"`
	SPK       string   `json:"spk_hex,omitempty"`
	C         int      `json:"c"`
	PublicKey string   `json:"public_key_hex"`
	JSON      string   `json:"json"`
	Link      string   `json:"link"`
}

type invalidVector struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type keyAuthVector struct {
	Name            string `json:"name"`
	Seed            string `json:"seed_hex"`
	KeyID           string `json:"key_id_hex"`
	ServerName      string `json:"server_name"`
	ExporterLabel   string `json:"exporter_label"`
	ExporterContext string `json:"exporter_context_hex"`
	ExporterOutput  string `json:"exporter_output_hex"`
	Message         string `json:"m1_hex"`
	Signature       string `json:"signature_hex"`
	Authorization   string `json:"authorization"`
}

type ticketAuthVector struct {
	Name            string `json:"name"`
	Ticket          string `json:"ticket_hex"`
	Secret          string `json:"ticket_secret_hex"`
	Early           bool   `json:"early"`
	ServerName      string `json:"server_name"`
	ExporterLabel   string `json:"exporter_label,omitempty"`
	ExporterContext string `json:"exporter_context_hex,omitempty"`
	ExporterOutput  string `json:"exporter_output_hex,omitempty"`
	Message         string `json:"m2_hex"`
	Tag             string `json:"tag_hex"`
	Authorization   string `json:"authorization"`
}

type capsuleVector struct {
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	Fields   map[string]any `json:"fields"`
	Encoding string         `json:"capsule_hex"`
}

type datagramVector struct {
	Name     string `json:"name"`
	FlowID   uint64 `json:"flow_id"`
	Payload  string `json:"payload_hex"`
	Datagram string `json:"http_datagram_payload_hex"`
	Capsule  string `json:"datagram_capsule_hex"`
}

type flowHeaderVectors struct {
	Valid   []flowHeaderEntry `json:"valid"`
	Invalid []string          `json:"invalid"`
}

type flowHeaderEntry struct {
	Value  string  `json:"value"`
	ID     uint64  `json:"id"`
	Offset *uint64 `json:"offset,omitempty"`
}

type authorityVectors struct {
	Valid   []authorityEntry `json:"valid"`
	Invalid []string         `json:"invalid"`
}

type authorityEntry struct {
	Value   string `json:"value"`
	Host    string `json:"host,omitempty"`
	Address string `json:"address,omitempty"`
	Port    uint16 `json:"port"`
}

type proxyStatusEntry struct {
	ErrorType string `json:"error_type"`
	Value     string `json:"proxy_status"`
	UDPError  uint64 `json:"udp_error"`
}

// seq returns n bytes counting up from start.
func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// fixedExporter returns a TLS exporter that knows one label and context and answers with output.
func fixedExporter(label string, context, output []byte) Exporter {
	return func(l string, c []byte, n int) ([]byte, error) {
		if l != label || !bytes.Equal(c, context) || n != len(output) {
			return nil, fmt.Errorf("unexpected exporter call %q %x %d", l, c, n)
		}
		return output, nil
	}
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	f := vectorFile{Description: []string{
		"Test vectors of Cuven Rome v1 (docs/protocol/ROME-v1.md §14), generated and checked by core/rome TestVectors.",
		"Byte strings are lowercase hex unless the field is a wire value (link, authorization, header values).",
		"The TLS exporter is given as its expected label, context and output: an implementation feeds the output",
		"to its own code in place of its TLS stack's exporter and must reproduce the message, signature or tag.",
		"Capsule encodings are complete capsules: type (varint), length (varint), value.",
	}}
	f.Links = linkVectors(t)
	f.InvalidLinks = invalidLinkVectors(t)
	f.KeyAuthorizations = keyAuthVectors(t)
	f.TicketAuthorizations = ticketAuthVectors(t)
	f.Capsules = capsuleVectors(t)
	f.Datagrams = datagramVectors(t)
	f.FlowHeaders = flowHeaderVectorsOf(t)
	f.Authorities = authorityVectorsOf(t)
	for _, e := range []struct {
		name string
		code uint64
	}{
		{ErrRequest, UDPErrRequest}, {ErrProhibited, UDPErrProhibited}, {ErrTerminated, UDPErrTerminated},
		{ErrLimit, UDPErrLimit}, {ErrDNS, UDPErrDNS}, {ErrUnroutable, UDPErrUnroutable},
		{ErrUnavailable, UDPErrUnavailable}, {ErrDNSTimeout, UDPErrDNSTimeout},
	} {
		value := ProxyStatus(e.name)
		if ProxyStatusError(value) != e.name {
			t.Fatalf("Proxy-Status %q", value)
		}
		f.ProxyStatus = append(f.ProxyStatus, proxyStatusEntry{ErrorType: e.name, Value: value, UDPError: e.code})
	}
	return f
}

func linkVectors(t *testing.T) []linkVector {
	var out []linkVector
	for _, c := range []struct {
		name string
		link Link
	}{
		{"pin, one IPv4 address, both carriers", Link{Name: "home", Hosts: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
			Port: 443, Pin: seq(0x10, 32)}},
		{"server name, IPv6 and IPv4 addresses, carrier Q only, server key, a non-ASCII name", Link{Name: "家里的手机",
			Hosts: []netip.Addr{netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("192.0.2.10")}, Port: 8443,
			SNI: "relay.example.com", ServerKey: seq(0xd0, 32), Carriers: CarrierQUIC}},
		{"server name and pin, carrier T only", Link{Name: "laptop", Hosts: []netip.Addr{netip.MustParseAddr("198.51.100.7")},
			Port: 443, SNI: "relay.example.com", Pin: seq(0x30, 32), Carriers: CarrierTCP}},
	} {
		l := c.link
		copy(l.KeyID[:], seq(0xa0, KeyIDSize))
		copy(l.Seed[:], seq(0x01, SeedSize))
		text, err := l.Encode()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseLink(text)
		if err != nil || parsed.String() != l.String() || parsed.Seed != l.Seed || parsed.Carriers != l.Carriers&3 {
			t.Fatalf("%s: round trip %v, %v", c.name, parsed, err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, LinkPrefix))
		if err != nil {
			t.Fatal(err)
		}
		v := linkVector{Name: c.name, N: l.Name, P: int(l.Port), SNI: l.SNI, KeyID: hex.EncodeToString(l.KeyID[:]),
			Seed: hex.EncodeToString(l.Seed[:]), C: l.Carriers, JSON: string(raw), Link: text,
			PublicKey: hex.EncodeToString(l.PrivateKey().Public().(ed25519.PublicKey))}
		if v.C == 0 {
			v.C = CarrierQUIC | CarrierTCP
		}
		for _, h := range l.Hosts {
			v.H = append(v.H, h.String())
		}
		if l.Pin != nil {
			v.Pin = hex.EncodeToString(l.Pin)
		}
		if l.ServerKey != nil {
			v.SPK = hex.EncodeToString(l.ServerKey)
		}
		out = append(out, v)
	}
	return out
}

func invalidLinkVectors(t *testing.T) []invalidVector {
	key := base64.RawURLEncoding.EncodeToString(seq(0xa0, KeyIDSize))
	seed := base64.RawURLEncoding.EncodeToString(seq(0x01, SeedSize))
	pin := hex.EncodeToString(seq(0x10, 32))
	good := `"v":1,"t":"rome","n":"home","h":["203.0.113.10"],"p":443,"pin":"` + pin + `","u":"` + key + `","k":"` + seed + `"`
	link := func(json string) string { return LinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(json)) }
	if _, err := ParseLink(link("{" + good + "}")); err != nil {
		t.Fatalf("the base of the invalid links does not parse: %v", err)
	}
	cases := []invalidVector{
		{"a duplicate key", link("{" + good + `,"n":"again"}`)},
		{"an unknown key", link("{" + good + `,"x":1}`)},
		{"a number as a string", link(strings.Replace("{"+good+"}", `"p":443`, `"p":"443"`, 1))},
		{"version 2", link(strings.Replace("{"+good+"}", `"v":1`, `"v":2`, 1))},
		{"neither sni nor pin", link(strings.Replace("{"+good+"}", `,"pin":"`+pin+`"`, "", 1))},
		{"an uppercase pin", link(strings.Replace("{"+good+"}", pin, strings.ToUpper(pin), 1))},
		{"a host name instead of an address", link(strings.Replace("{"+good+"}", `"203.0.113.10"`, `"relay.example.com"`, 1))},
		{"a 31-byte seed", link(strings.Replace("{"+good+"}", seed, base64.RawURLEncoding.EncodeToString(seq(0x01, 31)), 1))},
		{"base64 padding", link("{"+good+"}") + "="},
		{"another prefix", "ROME2:" + strings.TrimPrefix(link("{"+good+"}"), LinkPrefix)},
		{"carriers 4", link(strings.Replace("{"+good+"}", `"p":443`, `"p":443,"c":4`, 1))},
	}
	for _, c := range cases {
		if _, err := ParseLink(c.Value); err == nil {
			t.Fatalf("invalid link %q was accepted", c.Name)
		}
	}
	return cases
}

func keyAuthVectors(t *testing.T) []keyAuthVector {
	var out []keyAuthVector
	key := ed25519.NewKeyFromSeed(seq(0x01, SeedSize))
	var id KeyID
	copy(id[:], seq(0xa0, KeyIDSize))
	context := append([]byte(labelContext), id[:]...)
	e1 := seq(0x40, exporterSize)
	for _, c := range []struct{ name, serverName string }{
		{"with a server name", "relay.example.com"},
		{"without a server name (pin only)", ""},
	} {
		export := fixedExporter(ExporterAuthorization, context, e1)
		a, err := KeyAuthorization(key, id, export, c.serverName)
		if err != nil {
			t.Fatal(err)
		}
		m1, err := keyMessage(export, id, c.serverName)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseAuthorization(a.String())
		if err != nil || !VerifyKey(&parsed, key.Public().(ed25519.PublicKey), export, c.serverName) {
			t.Fatalf("%s: %v", c.name, err)
		}
		out = append(out, keyAuthVector{Name: c.name, Seed: hex.EncodeToString(key.Seed()), KeyID: hex.EncodeToString(id[:]),
			ServerName: c.serverName, ExporterLabel: ExporterAuthorization, ExporterContext: hex.EncodeToString(context),
			ExporterOutput: hex.EncodeToString(e1), Message: hex.EncodeToString(m1),
			Signature: hex.EncodeToString(a.Signature[:]), Authorization: a.String()})
	}
	return out
}

func ticketAuthVectors(t *testing.T) []ticketAuthVector {
	var out []ticketAuthVector
	ticket := seq(0xc0, 48)
	secret := seq(0x60, TicketSecretSize)
	e2 := seq(0x80, exporterSize)
	for _, c := range []struct {
		name       string
		early      bool
		serverName string
	}{
		{"1-RTT, with a server name", false, "relay.example.com"},
		{"0-RTT (early), with a server name", true, "relay.example.com"},
		{"1-RTT, without a server name", false, ""},
	} {
		var export Exporter
		if !c.early {
			export = fixedExporter(ExporterTicket, []byte(labelContext), e2)
		}
		a, err := TicketAuthorization(ticket, secret, c.early, export, c.serverName)
		if err != nil {
			t.Fatal(err)
		}
		var flags byte
		if c.early {
			flags = FlagEarly
		}
		m2 := append([]byte(labelTicketAuth), 0, flags)
		m2 = binary.BigEndian.AppendUint16(m2, uint16(len(c.serverName)))
		m2 = append(m2, c.serverName...)
		if !c.early {
			m2 = append(m2, e2...)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(m2)
		if !bytes.Equal(mac.Sum(nil), a.Tag[:]) {
			t.Fatalf("%s: the tag is not HMAC-SHA256(ticket_secret, M2)", c.name)
		}
		parsed, err := ParseAuthorization(a.String())
		if err != nil || parsed.Early() != c.early || !VerifyTicketTag(&parsed, secret, export, c.serverName) {
			t.Fatalf("%s: %v", c.name, err)
		}
		v := ticketAuthVector{Name: c.name, Ticket: hex.EncodeToString(ticket), Secret: hex.EncodeToString(secret),
			Early: c.early, ServerName: c.serverName, Message: hex.EncodeToString(m2), Tag: hex.EncodeToString(a.Tag[:]),
			Authorization: a.String()}
		if !c.early {
			v.ExporterLabel, v.ExporterContext, v.ExporterOutput = ExporterTicket, hex.EncodeToString([]byte(labelContext)),
				hex.EncodeToString(e2)
		}
		out = append(out, v)
	}
	return out
}

func capsuleVectors(t *testing.T) []capsuleVector {
	ticket := TicketCapsule{Lifetime: 604800, Ticket: seq(0xc0, 48)}
	copy(ticket.Secret[:], seq(0x60, TicketSecretSize))
	cases := []struct {
		name   string
		typ    uint64
		fields map[string]any
		enc    []byte
		check  func(value []byte) error
	}{
		{"ROME_SETTINGS", CapsuleSettings, map[string]any{"MAX_FLOWS (0x01)": 96, "RESUME_GRACE_MS (0x02)": 30000,
			"RESUME_BUFFER (0x03)": 1048576, "TURBO_MAX_RATE (0x04)": 12500000, "IDLE_TIMEOUT_MS (0x05)": 30000,
			"EARLY_DATA (0x06)": 1},
			AppendSettings(nil, Settings{SettingMaxFlows: 96, SettingResumeGraceMS: 30000, SettingResumeBuffer: 1 << 20,
				SettingTurboMaxRate: 12500000, SettingIdleTimeoutMS: 30000, SettingEarlyData: 1}),
			func(v []byte) error {
				s, err := ParseSettings(v)
				if err == nil && (len(s) != 6 || s.Get(SettingResumeBuffer, 0) != 1<<20) {
					err = errors.New("settings")
				}
				return err
			}},
		{"ROME_TICKET", CapsuleTicket, map[string]any{"ticket_secret_hex": hex.EncodeToString(ticket.Secret[:]),
			"lifetime_s": 604800, "ticket_hex": hex.EncodeToString(ticket.Ticket)}, AppendTicket(nil, &ticket),
			func(v []byte) error {
				p, err := ParseTicket(v)
				if err == nil && (p.Lifetime != 604800 || !bytes.Equal(p.Ticket, ticket.Ticket) || p.Secret != ticket.Secret) {
					err = errors.New("ticket")
				}
				return err
			}},
		{"ROME_FLOW_ACK", CapsuleFlowAck, map[string]any{"entries": []map[string]uint64{{"flow_id": 5, "received": 65536},
			{"flow_id": 9, "received": 1048576}}},
			AppendFlowAcks(nil, []FlowAck{{FlowID: 5, Received: 65536}, {FlowID: 9, Received: 1 << 20}}),
			func(v []byte) error {
				acks, err := ParseFlowAcks(v)
				if err == nil && (len(acks) != 2 || acks[1].Received != 1<<20) {
					err = errors.New("acks")
				}
				return err
			}},
		{"ROME_CC request: turbo at 100 Mbit/s", CapsuleCC, map[string]any{"mode": 1, "rate": 12500000, "reason": 0},
			AppendCC(nil, CC{Mode: ModeTurbo, Rate: 12500000}), func(v []byte) error { _, err := ParseCC(v); return err }},
		{"ROME_CC answer: turbo capped at 50 Mbit/s", CapsuleCC, map[string]any{"mode": 1, "rate": 6250000, "reason": 2},
			AppendCC(nil, CC{Mode: ModeTurbo, Rate: 6250000, Reason: CCCapped}),
			func(v []byte) error { _, err := ParseCC(v); return err }},
		{"ROME_PING with 4 bytes of padding", CapsulePing, map[string]any{"id": 7, "padding_hex": "00000000"},
			AppendPing(nil, CapsulePing, 7, make([]byte, 4)), func(v []byte) error { _, err := ParsePing(v); return err }},
		{"ROME_PONG", CapsulePong, map[string]any{"id": 7}, AppendPing(nil, CapsulePong, 7, nil),
			func(v []byte) error { _, err := ParsePing(v); return err }},
		{"ROME_PADDING of 8 bytes", CapsulePadding, map[string]any{"padding_hex": "0000000000000000"},
			AppendCapsule(nil, CapsulePadding, make([]byte, 8)), func([]byte) error { return nil }},
		{"ROME_GOAWAY: replaced by a resumed connection", CapsuleGoAway, map[string]any{"reason": 3, "retry_after_ms": 0},
			AppendGoAway(nil, GoAwayReplaced, 0), func(v []byte) error { _, _, err := ParseGoAway(v); return err }},
		{"ROME_UDP_OPEN: resumable", CapsuleUDPOpen, map[string]any{"flow_id": 9, "flags": 1, "authority": "dns.example.com:53"},
			AppendUDPOpen(nil, UDPOpen{FlowID: 9, Flags: UDPResumable, Authority: "dns.example.com:53"}),
			func(v []byte) error { _, err := ParseUDPOpen(v); return err }},
		{"ROME_UDP_OPEN: resume, IPv6", CapsuleUDPOpen, map[string]any{"flow_id": 9, "flags": 2, "authority": "[2001:db8::53]:53"},
			AppendUDPOpen(nil, UDPOpen{FlowID: 9, Flags: UDPResume, Authority: "[2001:db8::53]:53"}),
			func(v []byte) error { _, err := ParseUDPOpen(v); return err }},
		{"ROME_UDP_STATUS: open", CapsuleUDPStatus, map[string]any{"flow_id": 9, "status": 200, "error": 0},
			AppendUDPStatus(nil, UDPStatus{FlowID: 9, Status: 200}), func(v []byte) error { _, err := ParseUDPStatus(v); return err }},
		{"ROME_UDP_STATUS: prohibited", CapsuleUDPStatus, map[string]any{"flow_id": 11, "status": 403, "error": 2},
			AppendUDPStatus(nil, UDPStatus{FlowID: 11, Status: 403, Error: UDPErrProhibited}),
			func(v []byte) error { _, err := ParseUDPStatus(v); return err }},
		{"ROME_UDP_CLOSE", CapsuleUDPClose, map[string]any{"flow_id": 9}, AppendUDPClose(nil, 9),
			func(v []byte) error { _, err := ParseUDPClose(v); return err }},
	}
	var out []capsuleVector
	for _, c := range cases {
		r := NewCapsuleReader(bytes.NewReader(c.enc))
		typ, value, err := r.Next()
		if err != nil || typ != c.typ {
			t.Fatalf("%s: read back type %#x: %v", c.name, typ, err)
		}
		if err := c.check(value); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		out = append(out, capsuleVector{Name: c.name, Type: fmt.Sprintf("0x%x", c.typ), Fields: c.fields,
			Encoding: hex.EncodeToString(c.enc)})
	}
	return out
}

func datagramVectors(t *testing.T) []datagramVector {
	var out []datagramVector
	for _, c := range []struct {
		name    string
		flow    uint64
		payload []byte
	}{
		{"a DNS query on flow 9", 9, seq(0x00, 12)},
		{"flow 300 (two-byte flow ID)", 300, []byte("hello")},
	} {
		datagram := AppendDatagramPayload(nil, c.flow, c.payload)
		capsule := AppendCapsule(nil, CapsuleDatagram, datagram)
		id, payload, err := ParseDatagramPayload(datagram)
		if err != nil || id != c.flow || !bytes.Equal(payload, c.payload) {
			t.Fatalf("%s: %v", c.name, err)
		}
		out = append(out, datagramVector{Name: c.name, FlowID: c.flow, Payload: hex.EncodeToString(c.payload),
			Datagram: hex.EncodeToString(datagram), Capsule: hex.EncodeToString(capsule)})
	}
	return out
}

func flowHeaderVectorsOf(t *testing.T) flowHeaderVectors {
	var v flowHeaderVectors
	for _, value := range []string{"5", "4294967295", "5; o=0", "5;o=1048576", "5;   o=4611686018427387903"} {
		f, err := ParseFlowHeader(value)
		if err != nil {
			t.Fatalf("rome-flow %q: %v", value, err)
		}
		e := flowHeaderEntry{Value: value, ID: f.ID}
		if f.Resume {
			offset := f.Offset
			e.Offset = &offset
		}
		v.Valid = append(v.Valid, e)
	}
	v.Invalid = []string{"", "0", "05", "4294967296", "-1", "+5", "5 ", " 5", "5;", "5; o=", "5; o=01", "5; o=-1",
		"5; o=4611686018427387904", "5; p=1", "5; o=1; o=2", "0x5", "５"}
	for _, value := range v.Invalid {
		if _, err := ParseFlowHeader(value); err == nil {
			t.Fatalf("rome-flow %q was accepted", value)
		}
	}
	return v
}

func authorityVectorsOf(t *testing.T) authorityVectors {
	var v authorityVectors
	for _, value := range []string{"example.com:443", "Example.COM.:443", "localhost:8080", "192.0.2.1:53",
		"[2001:db8::1]:8443", "xn--fiqs8s.example:443"} {
		a, err := ParseAuthority(value)
		if err != nil {
			t.Fatalf("authority %q: %v", value, err)
		}
		e := authorityEntry{Value: value, Host: a.Host, Port: a.Port}
		if a.Addr.IsValid() {
			e.Address = a.Addr.String()
		}
		v.Valid = append(v.Valid, e)
	}
	v.Invalid = []string{"example.com", "example.com:0", "example.com:65536", "example.com:080", ":443",
		"2001:db8::1:443", "[fe80::1%eth0]:443", "[192.0.2.1]:443", "-a.example.com:443", "a-.example.com:443",
		"exa mple.com:443", "a..example.com:443", "example.com:443/", "例子.example:443"}
	for _, value := range v.Invalid {
		if _, err := ParseAuthority(value); err == nil {
			t.Fatalf("authority %q was accepted", value)
		}
	}
	return v
}

func TestVectors(t *testing.T) {
	data, err := json.MarshalIndent(buildVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if *updateVectors {
		if err := os.WriteFile(vectorsFile, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	published, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(published, data) {
		t.Fatalf("%s differs from what the code computes; if the wire format changed on purpose, run "+
			"go test ./rome -run TestVectors -update-vectors and update the spec", vectorsFile)
	}
}
