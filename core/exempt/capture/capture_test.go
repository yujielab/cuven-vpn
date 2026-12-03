package capture

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestRecorder(t *testing.T) (*Recorder, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	r := New("session-1", func(name string) bool { return name == "exempt.example.com" })
	r.now = c.now
	r.createdAt = c.t
	t.Cleanup(r.Close)
	return r, c
}

func do(t *testing.T, r *Recorder, op, id string) Status {
	t.Helper()
	var status Status
	if err := json.Unmarshal([]byte(r.Handle(`{"v":1,"op":"`+op+`","id":"`+id+`"}`)), &status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestCaptureLifecycle(t *testing.T) {
	r, c := newTestRecorder(t)
	if s := do(t, r, "status", ""); s.State != "idle" || s.Session != "session-1" {
		t.Fatalf("initial status %+v", s)
	}
	r.Query("bank.example.com", 1) // before capture: baseline only
	if s := do(t, r, "start", "A"); s.State != "capturing" || s.ID != "A" {
		t.Fatalf("start: %+v", s)
	}
	c.t = c.t.Add(3 * time.Second)
	r.Query("Bank.Example.com.", 1)
	r.Query("bank.example.com", 28)
	c.t = c.t.Add(time.Second)
	r.Query("exempt.example.com", 1)
	r.Query("bad_name..example", 1)
	if s := do(t, r, "status", "A"); s.Names != 2 || s.Seconds != 4 {
		t.Fatalf("capturing status %+v", s)
	}
	// Other ids change nothing.
	if s := do(t, r, "stop", "B"); s.State != "capturing" {
		t.Fatalf("stop with another id: %+v", s)
	}
	if s := do(t, r, "result", "A"); len(s.Obs) != 0 {
		t.Fatal("result before stop returned observations")
	}
	if s := do(t, r, "stop", "A"); s.State != "stopped" || s.Stop != "user" || s.Expires != int64(retention/time.Second) {
		t.Fatalf("stop: %+v", s)
	}
	result := do(t, r, "result", "A")
	if len(result.Obs) != 2 || result.Unparsed != 1 {
		t.Fatalf("result: %+v", result)
	}
	bank := result.Obs[0]
	if bank.Name != "bank.example.com" || bank.Count != 2 || bank.First != 3 || bank.Sources != SourceDNS ||
		bank.Queries != QueryA|QueryAAAA || bank.Baseline != BaselineRecent || bank.Exempt != 0 {
		t.Fatalf("bank observation %+v", bank)
	}
	if result.Obs[1].Exempt != 1 || result.Obs[1].Baseline != BaselineNone {
		t.Fatalf("exempt observation %+v", result.Obs[1])
	}
	// The result is repeatable until discarded; discard wipes it.
	if again := do(t, r, "result", "A"); len(again.Obs) != 2 {
		t.Fatal("result not repeatable")
	}
	if s := do(t, r, "discard", "A"); s.State != "idle" {
		t.Fatalf("discard: %+v", s)
	}
	if s := do(t, r, "result", "A"); len(s.Obs) != 0 || s.State != "idle" {
		t.Fatal("names survived discard")
	}
}

func TestCaptureTimeLimitAndRetention(t *testing.T) {
	r, c := newTestRecorder(t)
	do(t, r, "start", "A")
	r.Query("site.example.com", 1)
	c.t = c.t.Add(maxCapture)
	r.expire("A", "time")
	if s := do(t, r, "status", "A"); s.State != "stopped" || s.Stop != "time" {
		t.Fatalf("after the time limit: %+v", s)
	}
	r.expire("A", "retention")
	if s := do(t, r, "status", ""); s.State != "idle" {
		t.Fatalf("after retention: %+v", s)
	}
}

func TestBackgroundNames(t *testing.T) {
	r, c := newTestRecorder(t)
	// Polled every minute for five minutes before the capture.
	for range 5 {
		r.Query("telemetry.example.net", 1)
		r.Query("bank.example.com", 1)
		c.t = c.t.Add(time.Minute)
	}
	do(t, r, "start", "A")
	r.Query("telemetry.example.net", 1)
	for range 20 {
		r.Query("bank.example.com", 1) // the user retries the bank app: its rate rises
	}
	c.t = c.t.Add(time.Minute)
	do(t, r, "stop", "A")
	result := do(t, r, "result", "A")
	classes := map[string]uint8{}
	for _, o := range result.Obs {
		classes[o.Name] = o.Baseline
	}
	if classes["telemetry.example.net"] != BaselineBackground || classes["bank.example.com"] != BaselineRecent {
		t.Fatalf("baseline classes %v", classes)
	}
}

func TestOutboundDNSAndTLS(t *testing.T) {
	r, _ := newTestRecorder(t)
	r.Outbound(dnsPacket(t, "ignored.example.com")) // not capturing
	do(t, r, "start", "A")
	r.Outbound(dnsPacket(t, "own-dns.example.org"))
	hello := clientHello(t, "api.example.com")
	split := len(hello) / 2
	r.Outbound(tcpPacket(1000, hello[:split]))
	r.Outbound(tcpPacket(1000+uint32(split), hello[split:]))
	do(t, r, "stop", "A")
	result := do(t, r, "result", "A")
	got := map[string]uint8{}
	for _, o := range result.Obs {
		got[o.Name] = o.Sources
	}
	if got["own-dns.example.org"] != SourceOtherDNS || got["api.example.com"] != SourceTLS || len(got) != 2 {
		t.Fatalf("observations %v", got)
	}
}

func TestObservationLimit(t *testing.T) {
	r, _ := newTestRecorder(t)
	do(t, r, "start", "A")
	for i := range maxObservations + 5 {
		r.Query("n"+strings.Repeat("x", i%7)+itoa(i)+".example.com", 1)
	}
	if s := do(t, r, "status", "A"); s.Names != maxObservations || s.Dropped != 5 {
		t.Fatalf("limit: %+v", s)
	}
}

func TestBadRequests(t *testing.T) {
	r, _ := newTestRecorder(t)
	for _, request := range []string{"", "{}", `{"v":2,"op":"start","id":"A"}`, strings.Repeat("x", maxRequest+1)} {
		var status Status
		if err := json.Unmarshal([]byte(r.Handle(request)), &status); err != nil || status.State != "unavailable" {
			t.Errorf("Handle(%q) = %+v", request, status)
		}
	}
	if !strings.Contains(Unavailable("inactive"), `"reason":"inactive"`) {
		t.Fatal("unavailable reply")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

func dnsPacket(t *testing.T, name string) []byte {
	t.Helper()
	message := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0, 0, 1, 0, 1)
	packet := make([]byte, 28+len(message))
	packet[0], packet[9] = 0x45, 17
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], []byte{172, 16, 0, 2})
	copy(packet[16:20], []byte{9, 9, 9, 9})
	binary.BigEndian.PutUint16(packet[20:22], 50000)
	binary.BigEndian.PutUint16(packet[22:24], 53)
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(message)))
	copy(packet[28:], message)
	return packet
}

func tcpPacket(seq uint32, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0], packet[9] = 0x45, 6
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], []byte{172, 16, 0, 2})
	copy(packet[16:20], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(packet[20:22], 50001)
	binary.BigEndian.PutUint16(packet[22:24], 443)
	binary.BigEndian.PutUint32(packet[24:28], seq)
	packet[32] = 0x50
	copy(packet[40:], payload)
	return packet
}

func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
	}()
	buf := make([]byte, 16<<10)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	return buf[:n]
}
