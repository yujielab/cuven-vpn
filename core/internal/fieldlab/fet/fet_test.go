//go:build fieldlab

package fet

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
)

// bytesWithPopcount returns n non-printable bytes with exactly pop bits set in all (pop ≤ 8n), none in [0x20,
// 0x7e]: bytes of 0x80|x keep the high bit, so the printable rules never hold and Ex1 alone decides.
func bytesWithPopcount(n, pop int) []byte {
	out := make([]byte, n)
	if pop < n || pop > 8*n {
		panic("popcount out of range for high-bit bytes")
	}
	left := pop - n
	for i := range out {
		out[i] = 0x80
		for bit := 0; bit < 7 && left > 0; bit++ {
			out[i] |= 1 << bit
			left--
		}
	}
	return out
}

// Ex1 (§4.1): ≤ 3.4 and ≥ 4.6 bits per byte are exempt (bounds inclusive, as Algorithm 1 writes them); strictly
// between, a packet with no other exemption is flagged.
func TestEx1Bounds(t *testing.T) {
	for _, tc := range []struct {
		pop  int // over 10 bytes
		flag bool
	}{{34, false}, {35, true}, {40, true}, {45, true}, {46, false}, {20, false}, {70, false}} {
		pkt := bytesWithPopcount(10, tc.pop)
		v := Judge(TCP, pkt)
		if v.Flagged != tc.flag {
			t.Errorf("popcount %d/10 bytes: flagged %v, holds %b", tc.pop, v.Flagged, v.Holds)
		}
		if !tc.flag && v.First != Ex1 {
			t.Errorf("popcount %d/10: saved by %v", tc.pop, v.First)
		}
	}
	// §4.1: of the 256 single-byte-repeated patterns, exactly those with 4 of 8 bits set were blocked (40 of them,
	// after removing the ones another exemption covers).
	flagged := 0
	for b := range 256 {
		v := Judge(TCP, bytes.Repeat([]byte{byte(b)}, 50))
		if v.Flagged {
			flagged++
			if n := popcount(byte(b)); n != 4 {
				t.Errorf("byte %#x (%d bits) flagged", b, n)
			}
		}
	}
	if flagged != 40 {
		t.Errorf("%d single-byte patterns flagged; the paper found 40 (§4.1)", flagged)
	}
}

func popcount(b byte) int {
	n := 0
	for ; b != 0; b &= b - 1 {
		n++
	}
	return n
}

// flaggedBase is 30 bytes with exactly 4 bits each and none printable: flagged unless an exemption is added.
func flaggedBase(n int) []byte { return bytes.Repeat([]byte{0xf0}, n) }

// Ex2–Ex4 (§4.2) at their edges; printable means 0x20–0x7e.
func TestPrintableRules(t *testing.T) {
	if v := Judge(TCP, flaggedBase(30)); !v.Flagged {
		t.Fatalf("base packet not flagged: %b", v.Holds)
	}
	with := func(prefix string, n int) []byte { return append([]byte(prefix), flaggedBase(n)...) }
	// Ex2: six printable first bytes exempt, five do not. "0x33" has 4 bits: popcount stays 4/byte.
	if v := Judge(TCP, with("333333", 40)); v.Flagged || v.Holds&Ex2 == 0 {
		t.Errorf("six printable: %+v", v)
	}
	if v := Judge(TCP, with("33333", 40)); !v.Flagged {
		t.Errorf("five printable exempted: %+v", v)
	}
	// Ex3: more than half printable is exempt; exactly half is flagged ("less than or equal to half").
	half := make([]byte, 0, 40)
	for range 20 {
		half = append(half, '3', 0xf0) // never six in a row, never > 20 contiguous
	}
	if v := Judge(TCP, half); !v.Flagged {
		t.Errorf("exactly half printable exempted: %+v", v)
	}
	if v := Judge(TCP, append(half, '3', '3')); v.Flagged || v.Holds&Ex3 == 0 {
		t.Errorf("over half printable flagged: %+v", v)
	}
	// Ex4: 21 contiguous printable bytes exempt, 20 do not (placed after a non-printable first byte, so not Ex2).
	run := func(n int) []byte {
		p := append([]byte{0xf0}, bytes.Repeat([]byte{'3'}, n)...)
		return append(p, flaggedBase(60)...)
	}
	if v := Judge(TCP, run(20)); !v.Flagged {
		t.Errorf("20 contiguous exempted: %+v", v)
	}
	if v := Judge(TCP, run(21)); v.Flagged || v.Holds&Ex4 == 0 {
		t.Errorf("21 contiguous flagged: %+v", v)
	}
	// §4.2 "Other encodings": no exemption for Chinese text (UTF-8 bytes are ≥ 0x80).
	if v := Judge(TCP, []byte("我要让测试的中文没有例外规则我要让测试的中文没有例外规则")); v.Holds&(Ex2|Ex3|Ex4) != 0 {
		t.Errorf("UTF-8 Chinese counted as printable: %+v", v)
	}
}

// Ex5 (§4.3): the TLS record-header prefix and the four HTTP verbs, case-insensitive, with the space.
func TestProtocolFingerprints(t *testing.T) {
	for _, tc := range []struct {
		prefix []byte
		exempt Exemption
	}{
		{[]byte{0x16, 0x03, 0x01}, Ex5TLS}, {[]byte{0x17, 0x03, 0x03}, Ex5TLS}, {[]byte{0x16, 0x03, 0x09}, Ex5TLS},
		{[]byte{0x16, 0x03, 0x0a}, 0}, {[]byte{0x15, 0x03, 0x01}, 0}, {[]byte{0x16, 0x02, 0x01}, 0},
		{[]byte("GET "), Ex5HTTP}, {[]byte("get "), Ex5HTTP}, {[]byte("GeT "), Ex5HTTP}, {[]byte("PUT "), Ex5HTTP},
		{[]byte("POST "), Ex5HTTP}, {[]byte("HEAD "), Ex5HTTP}, {[]byte("TEG "), 0}, {[]byte("GET"), 0},
	} {
		v := Judge(TCP, append(append([]byte(nil), tc.prefix...), flaggedBase(40)...))
		if got := v.Holds & (Ex5TLS | Ex5HTTP); got != tc.exempt {
			t.Errorf("%q: Ex5 %b, want %b", tc.prefix, got, tc.exempt)
		}
		if tc.exempt == 0 && !v.Flagged {
			t.Errorf("%q exempted: %+v", tc.prefix, v)
		}
	}
	// A real ClientHello from crypto/tls is exempt by Ex5.
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: "hello.example", InsecureSkipVerify: true}).Handshake()
		client.Close()
	}()
	buf := make([]byte, 4096)
	n, _ := server.Read(buf)
	if v := Judge(TCP, buf[:n]); v.Flagged || v.Holds&Ex5TLS == 0 {
		t.Fatalf("a TLS ClientHello: %+v", v)
	}
}

// §4.4: the system is TCP only; Hypothetical is the payload's verdict as if it applied to UDP.
func TestUDPAndEmpty(t *testing.T) {
	v := Judge(UDP, flaggedBase(40))
	if v.Flagged || v.First != NotTCP || !v.Hypothetical {
		t.Fatalf("UDP: %+v", v)
	}
	if v := Judge(TCP, nil); v.Flagged || v.First != Empty || v.Hypothetical {
		t.Fatalf("empty: %+v", v)
	}
}

// Uniform random first packets: with no printable prefix, most fall inside the popcount band once they are long
// enough; short ones scatter outside it.
func TestRandomPackets(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	share := func(n int) float64 {
		flagged := 0
		for range 2000 {
			p := make([]byte, n)
			for i := range p {
				p[i] = byte(rng.Uint32())
			}
			if Judge(TCP, p).Flagged {
				flagged++
			}
		}
		return float64(flagged) / 2000
	}
	if s := share(300); s < 0.95 {
		t.Errorf("300-byte random packets: %.3f flagged", s)
	}
	if s := share(8); s > 0.8 {
		t.Errorf("8-byte random packets: %.3f flagged", s)
	}
}

func TestReportIntervals(t *testing.T) {
	var samples []Sample
	add := func(protocol, transport string, pkt []byte, n int) {
		for range n {
			samples = append(samples, Sample{Protocol: protocol, Transport: transport, Payload: hex.EncodeToString(pkt)})
		}
	}
	add("random", "tcp", flaggedBase(40), 30)
	add("random", "tcp", append([]byte("333333"), flaggedBase(40)...), 10)
	add("wg", "udp", flaggedBase(40), 20)
	table, err := Report(samples, BlockProbability)
	if err != nil || table.Label != Label || len(table.Rows) != 2 {
		t.Fatalf("%+v %v", table, err)
	}
	r := table.Rows[0]
	if r.Protocol != "random" || r.N != 40 || r.Flagged != 30 || r.FlaggedShare != 0.75 || r.Saved["Ex2 first six printable"] != 10 {
		t.Fatalf("%+v", r)
	}
	if !(r.FlaggedInterval[0] < 0.75 && 0.75 < r.FlaggedInterval[1]) || r.Blocked != 0.75*BlockProbability ||
		r.BlockedInterval[1] != r.FlaggedInterval[1]*BlockProbability {
		t.Fatalf("intervals %+v", r)
	}
	if lo, hi := r.FlaggedInterval[0], r.FlaggedInterval[1]; lo < 0.59 || lo > 0.62 || hi < 0.85 || hi > 0.87 {
		t.Errorf("Wilson 30/40: %.4f–%.4f (expected ≈ 0.598–0.858)", lo, hi)
	}
	w := table.Rows[1]
	if w.Flagged != 0 || w.Hypothetical != 1 || w.Saved["UDP (TCP only)"] != 20 {
		t.Fatalf("udp row %+v", w)
	}
	md := table.Markdown()
	if !strings.Contains(md, Label) || !strings.Contains(md, "| wg |") {
		t.Fatal(md)
	}
	if _, err := Report(samples, 1.5); err == nil {
		t.Fatal("p 1.5 accepted")
	}
}

func TestReadSamples(t *testing.T) {
	good := `{"protocol":"ss2022","transport":"tcp","payload":"00ff"}` + "\n\n" + `{"protocol":"awg","mode":"junk","transport":"udp","payload":""}`
	s, err := ReadSamples(strings.NewReader(good))
	if err != nil || len(s) != 2 || s[1].Mode != "junk" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{
		`{"protocol":"x","transport":"sctp","payload":""}`,
		`{"protocol":"x","transport":"tcp","payload":"zz"}`,
		`{"protocol":"x","transport":"tcp","payload":"","addr":"192.0.2.1"}`, // no extra fields: no addresses
		`{"transport":"tcp","payload":""}`,
		`{"protocol":"x","transport":"tcp","payload":"` + strings.Repeat("00", MaxPayload+1) + `"}`,
	} {
		if _, err := ReadSamples(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %.80s", bad)
		}
	}
}

func FuzzJudge(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\n"), true)
	f.Add([]byte{0x16, 0x03, 0x01, 0, 5}, false)
	f.Add(flaggedBase(30), true)
	f.Fuzz(func(t *testing.T, pkt []byte, tcp bool) {
		tr := UDP
		if tcp {
			tr = TCP
		}
		v := Judge(tr, pkt)
		if v.Flagged != (v.Holds == 0) || v.Flagged && !tcp || (v.First == 0) != v.Flagged {
			t.Fatalf("%+v", v)
		}
		if tcp && v.Hypothetical != v.Flagged {
			t.Fatalf("hypothetical differs on TCP: %+v", v)
		}
	})
}
