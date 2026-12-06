//go:build fieldlab

package fet

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"math"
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
	// The printable range's edges: 0x20 and 0x7e count, 0x1f and 0x7f do not, for Ex2, Ex3 and Ex4. Each edge byte
	// is paired with a partner so popcount stays out of Ex1's way: the packets below are 4 bits/byte on average.
	for _, tc := range []struct {
		b         byte
		printable bool
	}{{0x20, true}, {0x7e, true}, {0x1f, false}, {0x7f, false}} {
		// Ex2: six of b, then filler balancing popcount to 4/byte overall.
		ex2 := append(bytes.Repeat([]byte{tc.b}, 6), balance(tc.b, 6, 60)...)
		// Ex3: 21 of b spaced out (never two in a row) among 20 non-printable bytes: 21 of 41.
		var ex3 []byte
		for i := range 21 {
			ex3 = append(ex3, tc.b)
			if i < 20 {
				ex3 = append(ex3, 0xf0)
			}
		}
		// Ex4: 21 contiguous b after a non-printable first byte, in a packet whose printable share stays ≤ half.
		ex4 := append(append([]byte{0xf0}, bytes.Repeat([]byte{tc.b}, 21)...), balance(tc.b, 21, 120)...)
		for name, pkt := range map[string][]byte{"Ex2": ex2, "Ex4": ex4} {
			if v := Judge(TCP, pkt); v.Holds&(Ex2|Ex3|Ex4) != 0 != tc.printable {
				t.Errorf("%s with %#x: holds %b", name, tc.b, v.Holds)
			}
		}
		if v := Judge(TCP, ex3); v.Holds&Ex3 != 0 != tc.printable {
			t.Errorf("Ex3 with %#x: holds %b", tc.b, v.Holds)
		}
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
		{[]byte("HEAD"), 0}, {[]byte("POST"), 0}, {[]byte("PUT"), 0}, {[]byte("hEaD "), Ex5HTTP},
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
	if v := Judge(UDP, nil); v.First != NotTCP || v.Holds != NotTCP|Empty {
		t.Fatalf("empty UDP: %+v (NotTCP comes first in the order)", v)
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
	if r.Protocol != "random" || r.N != 40 || !r.Applicable || *r.Flagged != 30 || *r.FlaggedShare != 0.75 || r.Saved["Ex2 first six printable"] != 10 {
		t.Fatalf("%+v", r)
	}
	if want := 1 - math.Pow(1-0.75*BlockProbability, 10); math.Abs(*r.BlockWithin10-want) > 1e-12 {
		t.Fatalf("block within 10: %v, want %v", *r.BlockWithin10, want)
	}
	// Wilson score interval for 30/40 at z = 1.96: 0.59807–0.85808 (computed by hand from the formula).
	if lo, hi := r.FlaggedInterval[0], r.FlaggedInterval[1]; math.Abs(lo-0.59807) > 1e-4 || math.Abs(hi-0.85808) > 1e-4 {
		t.Errorf("Wilson 30/40: %.5f–%.5f", lo, hi)
	}
	for _, tc := range []struct {
		k, n   int
		lo, hi float64
	}{{0, 10, 0, 0.27753}, {10, 10, 0.72247, 1}, {1, 2, 0.09453, 0.90547}} {
		if _, lo, hi := wilson(tc.k, tc.n); math.Abs(lo-tc.lo) > 1e-4 || math.Abs(hi-tc.hi) > 1e-4 {
			t.Errorf("Wilson %d/%d: %.5f–%.5f, want %.5f–%.5f", tc.k, tc.n, lo, hi, tc.lo, tc.hi)
		}
	}
	w := table.Rows[1]
	if w.Applicable || w.Flagged != nil || w.FlaggedShare != nil || w.BlockWithin10 != nil || w.TCPRuleOnUDP != 1 || w.Saved["UDP (TCP only)"] != 20 {
		t.Fatalf("udp row %+v", w)
	}
	// In JSON a UDP row carries no flagged fields at all (not a measured 0 %), a TCP row carries them.
	js, _ := json.Marshal(table)
	var decoded struct{ Rows []map[string]any }
	json.Unmarshal(js, &decoded)
	for _, row := range decoded.Rows {
		_, has := row["flaggedShare"]
		if row["applicable"] != (row["transport"] == "tcp") || has != (row["transport"] == "tcp") {
			t.Errorf("JSON row %v", row)
		}
	}
	md := table.Markdown()
	if !strings.Contains(md, Label) || !strings.Contains(md, Caveat) || !strings.Contains(md, "| wg |  | udp | 20 | — (TCP only) | — (TCP only) |") ||
		!strings.Contains(md, "Sensitivity note, not a verdict") || !strings.Contains(md, "| wg |  | 20 | 100.0 %") ||
		!strings.Contains(md, "if the server is in an affected range (§6)") || !strings.Contains(md, "Wilson 95 %") {
		t.Fatal(md)
	}
	piped, _ := Report([]Sample{{Protocol: "a|b", Mode: "x\ny", Transport: "tcp", Payload: "00"}}, BlockProbability)
	if !strings.Contains(piped.Markdown(), `| a\|b | x y | tcp |`) {
		t.Fatal(piped.Markdown())
	}
	if empty, _ := Report(nil, BlockProbability); empty.Rows == nil {
		t.Fatal("empty input: rows null")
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
		`{"protocol":"x","transport":"tcp","payload":""} {"addr":"192.0.2.1"}`,
		`{"PROTOCOL":"x","transport":"tcp","payload":""}`,
		`{"protocol":"203.0.113.5:443","transport":"tcp","payload":""}`, // labels only: no address
		`{"protocol":"Solomon","transport":"tcp","payload":""}`,
		`{"protocol":"-x","transport":"tcp","payload":""}`,
		`{"protocol":"x","mode":"a b","transport":"tcp","payload":""}`,
		`{"protocol":"` + strings.Repeat("x", 33) + `","transport":"tcp","payload":""}`,
		`{"protocol":"x","transport":"tcp","payload":""} x`,
		`{"transport":"tcp","payload":""}`,
		`{"protocol":"x","transport":"tcp","payload":"` + strings.Repeat("00", MaxPayload+1) + `"}`,
	} {
		if _, err := ReadSamples(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %.80s", bad)
		}
	}
	long := good + "\n" + `{"protocol":"` + strings.Repeat("p", 70<<10) + `","transport":"tcp","payload":""}`
	if _, err := ReadSamples(strings.NewReader(long)); err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Errorf("an over-long line: %v", err)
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

// balance returns n non-printable bytes (high bit set) that bring a packet starting with k copies of b to an
// average of 4 bits per byte, as near as whole bytes allow, so Ex1 does not exempt it.
func balance(b byte, k, n int) []byte {
	need := 4*(k+n) - k*popcount(b) // bits the filler must carry
	out := make([]byte, n)
	for i := range out {
		left := n - i
		bitsHere := min(8, max(1, (need+left-1)/left))
		var v byte = 0x80
		for j := 0; j < bitsHere-1; j++ {
			v |= 1 << j
		}
		out[i] = v
		need -= bitsHere
	}
	return out
}

func FuzzReadSamples(f *testing.F) {
	f.Add(`{"protocol":"ss2022","transport":"tcp","payload":"00ff"}`)
	f.Add(`{"protocol":"a","mode":"b","transport":"udp","payload":""} {"x":1}`)
	f.Fuzz(func(t *testing.T, in string) {
		samples, err := ReadSamples(strings.NewReader(in))
		if err != nil {
			return
		}
		for _, s := range samples {
			if s.Protocol == "" || s.Transport != "tcp" && s.Transport != "udp" || len(s.Payload) > 2*MaxPayload {
				t.Fatalf("accepted %+v", s)
			}
		}
		if _, err := Report(samples, BlockProbability); err != nil {
			t.Fatal(err)
		}
	})
}
