package mobile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/hy2"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func TestDecodeBatch(t *testing.T) {
	batch := []byte{0, 3, 0x45, 1, 2, 0, 2, 0x60, 3}
	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, 1380, &packets)
	if err != nil || count != 2 || !bytes.Equal(packets[0], batch[2:5]) || !bytes.Equal(packets[1], batch[7:]) {
		t.Fatalf("decodeBatch returned %d packets, %v", count, err)
	}

	limit := bytes.Repeat([]byte{0, 1, 0x45}, maxBatchPackets)
	if count, err := decodeBatch(limit, 1380, &packets); err != nil || count != maxBatchPackets {
		t.Fatalf("valid maximum batch returned %d packets, %v", count, err)
	}
}

func TestDecodeRejectsMalformedBatches(t *testing.T) {
	oversize := make([]byte, 1381+packetHeaderLen)
	binary.BigEndian.PutUint16(oversize, 1381)

	for name, batch := range map[string][]byte{
		"truncated header":  {0, 1, 0x45, 0},
		"truncated payload": {0, 2, 0x45},
		"empty record":      {0, 0},
		"above MTU":         oversize,
		"too many packets":  bytes.Repeat([]byte{0, 1, 0x45}, maxBatchPackets+1),
	} {
		t.Run(name, func(t *testing.T) {
			var packets [maxBatchPackets][]byte
			count, err := decodeBatch(batch, 1380, &packets)
			if count != 0 || !errors.Is(err, errInvalidBatch) {
				t.Fatalf("decodeBatch returned %d packets, %v", count, err)
			}
		})
	}
}

func TestWriteBatchPrivacyPolicy(t *testing.T) {
	ipv4 := func(protocol byte, transport []byte) []byte {
		packet := make([]byte, 20, 20+len(transport))
		packet[0], packet[9] = 0x45, protocol
		binary.BigEndian.PutUint16(packet[2:4], uint16(20+len(transport)))
		copy(packet[16:20], []byte{1, 1, 1, 1})
		return append(packet, transport...)
	}
	udp := func(port uint16, payload []byte) []byte {
		header := make([]byte, 8, 8+len(payload))
		binary.BigEndian.PutUint16(header[0:2], 49152)
		binary.BigEndian.PutUint16(header[2:4], port)
		binary.BigEndian.PutUint16(header[4:6], uint16(8+len(payload)))
		return ipv4(17, append(header, payload...))
	}
	stunPayload := make([]byte, 20)
	copy(stunPayload, []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}) // STUN binding request
	stun := udp(45000, stunPayload)
	quic := udp(443, []byte{0xc0, 0, 0, 0, 1})
	dns := udp(53, make([]byte, 12))
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 49152)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = 0x50
	https := ipv4(6, tcp)
	var batch []byte
	for _, packet := range [][]byte{stun, quic, dns, https} {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}

	for _, test := range []struct {
		name   string
		policy packetPolicy
		want   [][]byte
	}{
		{"normal", packetPolicy{}, [][]byte{stun, quic, dns, https}},
		{"high security", packetPolicy{blockPlainDNS: true}, [][]byte{stun, quic, https}},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, sink := NewEngine(), &recordingTunnel{}
			defer engine.Stop()
			open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
			if err := engine.start(1280, test.policy, open); err != nil {
				t.Fatal(err)
			}
			if err := engine.WriteBatch(batch); err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(sink.packets, test.want, bytes.Equal) {
				t.Fatalf("forwarded packets: got %x, want %x", sink.packets, test.want)
			}
		})
	}
}

type recordingTunnel struct{ packets [][]byte }

func (r *recordingTunnel) WritePacket(packet []byte) error {
	r.packets = append(r.packets, bytes.Clone(packet))
	return nil
}

func (*recordingTunnel) ReadPacket(context.Context) ([]byte, error) { return nil, io.EOF }
func (*recordingTunnel) TryReadPacket() []byte                      { return nil }
func (*recordingTunnel) Close() error                               { return nil }

func TestStopBeforeStart(t *testing.T) {
	engine := NewEngine()
	engine.Stop()
	engine.Stop()
	if err := engine.Start("127.0.0.1:443", "test", "localhost", "", 0, 1380, false, false, false); !errors.Is(err, errEngineUsed) {
		t.Fatalf("Start after Stop returned %v", err)
	}
	if _, err := engine.ReadBatch(); !errors.Is(err, errEngineInactive) {
		t.Fatalf("ReadBatch after Stop returned %v", err)
	}
	if err := engine.WriteBatch(nil); !errors.Is(err, errEngineInactive) {
		t.Fatalf("WriteBatch after Stop returned %v", err)
	}
}

func TestStopCancelsStartup(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if err := socket.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	engine := NewEngine()
	defer engine.Stop()
	started := make(chan error, 1)
	go func() {
		started <- engine.Start(socket.LocalAddr().String(), "test", "localhost", "", 0, 1380, false, false, false)
	}()
	var packet [2048]byte
	if _, _, err := socket.ReadFrom(packet[:]); err != nil {
		t.Fatalf("waiting for transport dial: %v", err)
	}

	engine.Stop()
	select {
	case err := <-started:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Start returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not unblock after Stop")
	}
}

func encodeTestBatch(packets ...[]byte) []byte {
	var batch []byte
	for _, packet := range packets {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}
	return batch
}

func decodeTestBatch(t *testing.T, batch []byte) [][]byte {
	t.Helper()
	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, maxMTU, &packets)
	if err != nil {
		t.Fatalf("ReadBatch returned a malformed batch: %v", err)
	}
	return packets[:count]
}

func TestParseCertificatePin(t *testing.T) {
	digest := sha256.Sum256([]byte("leaf certificate"))
	lower := hex.EncodeToString(digest[:])
	var colons []string
	for i := 0; i < len(lower); i += 2 {
		colons = append(colons, strings.ToUpper(lower[i:i+2]))
	}
	for name, input := range map[string]string{
		"lowercase":  lower,
		"uppercase":  strings.ToUpper(lower),
		"colons":     strings.Join(colons, ":"),
		"spaces":     strings.Join(colons, " "),
		"mixed":      " " + strings.Join(colons[:16], ":") + " : " + strings.Join(colons[16:], "") + " ",
		"mixed case": lower[:32] + strings.ToUpper(lower[32:]),
	} {
		pin, err := parseCertificatePin(input)
		if err != nil || !bytes.Equal(pin, digest[:]) {
			t.Errorf("%s: parseCertificatePin returned %x, %v", name, pin, err)
		}
	}
	if pin, err := parseCertificatePin(""); pin != nil || err != nil {
		t.Fatalf("empty pin returned %x, %v", pin, err)
	}
	for name, input := range map[string]string{
		"separators only": " : ",
		"too short":       lower[:62],
		"odd length":      lower[:63],
		"too long":        lower + "00",
		"not hexadecimal": "g" + lower[1:],
		"tab":             lower[:32] + "\t" + lower[32:],
		"dash":            lower[:32] + "-" + lower[32:],
		"base64":          base64.StdEncoding.EncodeToString(digest[:]),
		"sha1 length":     lower[:40],
		"non-ASCII":       lower[:62] + "é",
	} {
		if pin, err := parseCertificatePin(input); pin != nil || !errors.Is(err, errInvalidPin) {
			t.Errorf("%s: parseCertificatePin returned %x, %v", name, pin, err)
		}
	}
}

func TestSelectSizePolicy(t *testing.T) {
	if policy, err := selectSizePolicy(0); policy != nil || err != nil {
		t.Fatalf("mode 0 returned %T, %v; want the default policy (nil)", policy, err)
	}
	policy, err := selectSizePolicy(1)
	if err != nil {
		t.Fatalf("mode 1: %v", err)
	}
	if _, ok := policy.(*shaping.Provable); !ok {
		t.Fatalf("mode 1 returned %T, want *shaping.Provable", policy)
	}
	for _, mode := range []int64{-1, 2, 255} {
		if policy, err := selectSizePolicy(mode); policy != nil || !errors.Is(err, errInvalidShaping) {
			t.Errorf("mode %d returned %T, %v", mode, policy, err)
		}
	}
}

func TestShaperFailureIsNotSubstituted(t *testing.T) {
	broken := errors.New("built-in channel tables failed their checks")
	for name, loader := range map[string]func() (cuventransport.SizePolicy, error){
		"error":      func() (cuventransport.SizePolicy, error) { return nil, broken },
		"nil policy": func() (cuventransport.SizePolicy, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			restore := newShaperPolicy
			newShaperPolicy = loader
			t.Cleanup(func() { newShaperPolicy = restore })
			opened := false
			hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) {
				opened = true
				return &recordingTunnel{}, nil
			})

			if policy, err := selectSizePolicy(1); policy != nil || err == nil {
				t.Fatalf("selectSizePolicy returned %T, %v", policy, err)
			}
			engine := NewEngine()
			defer engine.Stop()
			err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, false, "", "", 1)
			if err == nil || opened {
				t.Fatalf("StartWireGuard returned %v, opened %v", err, opened)
			}
			if name == "error" && !errors.Is(err, broken) {
				t.Fatalf("StartWireGuard returned %v, want the loader error", err)
			}
		})
	}
}

// hookWireGuard replaces the WireGuard transport for one test.
func hookWireGuard(t *testing.T, open func(context.Context, wg.Config, int) (packetTunnel, error)) {
	t.Helper()
	restore := openWireGuard
	openWireGuard = open
	t.Cleanup(func() { openWireGuard = restore })
}

func TestStartWireGuardConfiguration(t *testing.T) {
	digest := sha256.Sum256([]byte("relay certificate"))
	for _, test := range []struct {
		name                    string
		blockLAN, high, https3  bool
		pin                     string
		shaping                 int64
		wantPin                 []byte
		wantShaper, wantInbound bool
	}{
		{name: "default"},
		{name: "LAN blocked", blockLAN: true},
		{name: "high security", high: true, wantInbound: true},
		{name: "pinned HTTPS/3", https3: true, pin: strings.ToUpper(hex.EncodeToString(digest[:])), wantPin: digest[:]},
		{name: "provable shaping", shaping: 1, wantShaper: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var got wg.Config
			var gotMTU int
			sink := &recordingTunnel{}
			hookWireGuard(t, func(_ context.Context, cfg wg.Config, mtu int) (packetTunnel, error) {
				got, gotMTU = cfg, mtu
				return sink, nil
			})
			engine := NewEngine()
			defer engine.Stop()
			err := engine.StartWireGuard("relay.example:443", "private", "public", "psk", "relay", 1380,
				test.blockLAN, test.high, test.https3, "relay.example", test.pin, test.shaping)
			if err != nil {
				t.Fatal(err)
			}
			if got.Endpoint != "relay.example:443" || got.PrivateKey != "private" || got.PeerPublicKey != "public" ||
				got.PresharedKey != "psk" || got.TransportKey != "relay" || got.ServerName != "relay.example" ||
				got.HTTPS3 != test.https3 || gotMTU != 1380 {
				t.Fatalf("wg.Config = %+v, MTU %d", got, gotMTU)
			}
			if !bytes.Equal(got.CertificatePin, test.wantPin) {
				t.Fatalf("certificate pin %x, want %x", got.CertificatePin, test.wantPin)
			}
			shaper, provable := got.SizePolicy.(*shaping.Provable)
			if provable != test.wantShaper || (!test.wantShaper && got.SizePolicy != nil) {
				t.Fatalf("size policy %T, want the provable shaper %v", got.SizePolicy, test.wantShaper)
			}
			stats := engine.Stats()
			if test.wantShaper {
				// The counters are the session's own shaper's.
				shaper.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452)
				stats = engine.Stats()
				_, tables, err := channel.Builtin()
				if err != nil {
					t.Fatal(err)
				}
				if stats.ShaperModel != "builtin" || stats.ChannelVersion != fmt.Sprintf("内置 v2 · %x", tables[len(tables)-32:][:4]) ||
					stats.ChannelDraws != int64(shaper.Stats().Draws) || stats.ChannelBudgetEmpty < 0 || stats.LengthEnvelopes != 1 || stats.LengthShown {
					t.Fatalf("shaper stats %+v", stats)
				}
			} else if stats.ShaperModel != "" || stats.ChannelVersion != "" || stats.ChannelDraws != -1 || stats.ChannelLengthened != -1 ||
				stats.ChannelBudgetEmpty != -1 || stats.LengthEnvelopes != -1 || stats.LengthWireLow != -1 || stats.LengthDefaultPadding != -1 || stats.LengthShown {
				t.Fatalf("stats without the shaper %+v", stats)
			}
			live := engine.current()
			want := packetPolicy{blockLAN: test.blockLAN, blockPlainDNS: test.high, filterInbound: test.high}
			if live.policy != want || (live.inbound != nil) != test.wantInbound {
				t.Fatalf("policy %+v, inbound filter %v", live.policy, live.inbound != nil)
			}
		})
	}
}

func TestStartWireGuardRejectsInvalidOptions(t *testing.T) {
	opened := false
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) {
		opened = true
		return &recordingTunnel{}, nil
	})
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:443", "", "", "", "", 1280, false, false, true, "", "abc", 0); !errors.Is(err, errInvalidPin) {
		t.Fatalf("invalid pin returned %v", err)
	}
	if err := engine.StartWireGuard("192.0.2.1:443", "", "", "", "", 1280, false, false, false, "", "", 2); !errors.Is(err, errInvalidShaping) {
		t.Fatalf("invalid shaping mode returned %v", err)
	}
	if opened {
		t.Fatal("the transport was opened with invalid options")
	}
	// Rejected options leave the engine unused.
	if err := engine.StartWireGuard("192.0.2.1:443", "", "", "", "", 1280, false, false, false, "", "", 0); err != nil || !opened {
		t.Fatalf("valid start returned %v, opened %v", err, opened)
	}
}

func TestWireGuardPinRequiresHTTPS3(t *testing.T) {
	digest := sha256.Sum256([]byte("relay certificate"))
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	engine := NewEngine()
	defer engine.Stop()
	err := engine.StartWireGuard("192.0.2.1:51820", key, key, "", key, 1280, false, true, false, "", hex.EncodeToString(digest[:]), 0)
	if err == nil || !strings.Contains(err.Error(), "HTTPS/3") {
		t.Fatalf("a pin without HTTPS/3 returned %v", err)
	}
}

func TestSetTransportPreference(t *testing.T) {
	engine := NewEngine()
	if got := engine.transportPreference(); got != transportAuto {
		t.Fatalf("new engine transport preference %d", got)
	}
	for _, preference := range []int64{-1, 3, 100} {
		if err := engine.SetTransportPreference(preference); !errors.Is(err, errInvalidTransport) {
			t.Fatalf("preference %d returned %v", preference, err)
		}
	}
	if got := engine.transportPreference(); got != transportAuto {
		t.Fatalf("a rejected preference changed it to %d", got)
	}
	for _, preference := range []int64{transportPreferTCP, transportHTTPS3Only, transportAuto, transportHTTPS3Only} {
		if err := engine.SetTransportPreference(preference); err != nil || engine.transportPreference() != preference {
			t.Fatalf("preference %d: %v, now %d", preference, err, engine.transportPreference())
		}
	}

	// A started or stopped engine refuses it, like SetObfuscationLevel.
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return &recordingTunnel{}, nil })
	if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := engine.SetTransportPreference(transportPreferTCP); !errors.Is(err, errEngineUsed) {
		t.Fatalf("SetTransportPreference after start returned %v", err)
	}
	engine.Stop()
	if err := engine.SetTransportPreference(transportAuto); !errors.Is(err, errEngineUsed) {
		t.Fatalf("SetTransportPreference after Stop returned %v", err)
	}
	if got := engine.transportPreference(); got != transportHTTPS3Only {
		t.Fatalf("a refused preference changed it to %d", got)
	}
}

func TestPreferredCarriers(t *testing.T) {
	for _, test := range []struct {
		preference int64
		https3     bool
		want       []wg.Carrier
	}{
		{transportAuto, true, nil},
		{transportPreferTCP, true, []wg.Carrier{wg.CarrierTCP, wg.CarrierHTTPS3}},
		{transportHTTPS3Only, true, []wg.Carrier{wg.CarrierHTTPS3}},
		// Raw UDP keeps its only carrier whatever the preference.
		{transportAuto, false, nil},
		{transportPreferTCP, false, nil},
		{transportHTTPS3Only, false, nil},
	} {
		if got := preferredCarriers(test.preference, test.https3); !slices.Equal(got, test.want) || (got == nil) != (test.want == nil) {
			t.Errorf("preferredCarriers(%d, %v) = %v, want %v", test.preference, test.https3, got, test.want)
		}
	}
}

// TestStartWireGuardTransportPreference checks the wg.Config each preference
// produces, without a relay.
func TestStartWireGuardTransportPreference(t *testing.T) {
	for _, test := range []struct {
		name       string
		preference int64
		set        bool
		https3     bool
		want       []wg.Carrier
	}{
		{name: "new engine", https3: true},
		{name: "automatic", preference: transportAuto, set: true, https3: true},
		{name: "TCP first", preference: transportPreferTCP, set: true, https3: true, want: []wg.Carrier{wg.CarrierTCP, wg.CarrierHTTPS3}},
		{name: "HTTPS/3 only", preference: transportHTTPS3Only, set: true, https3: true, want: []wg.Carrier{wg.CarrierHTTPS3}},
		{name: "raw UDP ignores TCP first", preference: transportPreferTCP, set: true},
		{name: "raw UDP ignores HTTPS/3 only", preference: transportHTTPS3Only, set: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var got wg.Config
			opened := false
			hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
				got, opened = cfg, true
				return &recordingTunnel{}, nil
			})
			engine := NewEngine()
			defer engine.Stop()
			if test.set {
				if err := engine.SetTransportPreference(test.preference); err != nil {
					t.Fatal(err)
				}
			}
			if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, test.https3, "", "", 0); err != nil {
				t.Fatal(err)
			}
			if !opened || got.HTTPS3 != test.https3 || !slices.Equal(got.Carriers, test.want) || (got.Carriers == nil) != (test.want == nil) {
				t.Fatalf("wg.Config HTTPS3 %v, carriers %v; want %v", got.HTTPS3, got.Carriers, test.want)
			}
		})
	}
}

func TestStartIgnoresTransportPreference(t *testing.T) {
	refused := errors.New("test dial refused")
	dialed := 0
	restore := dialHY2Session
	dialHY2Session = func(context.Context, hy2.Config) (*hy2.Session, error) {
		dialed++
		return nil, refused
	}
	t.Cleanup(func() { dialHY2Session = restore })
	for _, preference := range []int64{transportPreferTCP, transportHTTPS3Only} {
		engine := NewEngine()
		if err := engine.SetTransportPreference(preference); err != nil {
			t.Fatal(err)
		}
		if err := engine.Start("192.0.2.1:443", "secret", "hy2.example", "", 0, 1380, false, false, false); !errors.Is(err, refused) {
			t.Fatalf("Start with preference %d returned %v", preference, err)
		}
	}
	if dialed != 2 {
		t.Fatalf("dialed %d times, want 2", dialed)
	}
}

func TestStartPassesCertificatePin(t *testing.T) {
	digest := sha256.Sum256([]byte("hy2 certificate"))
	var got []hy2.Config
	refused := errors.New("test dial refused")
	restore := dialHY2Session
	dialHY2Session = func(_ context.Context, cfg hy2.Config) (*hy2.Session, error) {
		got = append(got, cfg)
		return nil, refused
	}
	t.Cleanup(func() { dialHY2Session = restore })

	if err := NewEngine().Start("192.0.2.1:443", "secret", "hy2.example", "0"+hex.EncodeToString(digest[:]), 0, 1380, true, false, true); !errors.Is(err, errInvalidPin) {
		t.Fatalf("invalid pin returned %v", err)
	}
	if len(got) != 0 {
		t.Fatal("dialed with an invalid pin")
	}
	for _, pin := range []string{"", hex.EncodeToString(digest[:]), hex.EncodeToString(digest[:])} {
		if err := NewEngine().Start("192.0.2.1:443", "secret", "hy2.example", pin, 7, 1380, true, false, true); !errors.Is(err, refused) {
			t.Fatalf("Start returned %v", err)
		}
	}
	if len(got) != 3 || got[0].CertificatePin != nil || !bytes.Equal(got[1].CertificatePin, digest[:]) {
		t.Fatalf("dialed with %+v", got)
	}
	cfg := got[1]
	if cfg.Address != "192.0.2.1:443" || cfg.Auth != "secret" || cfg.ServerName != "hy2.example" ||
		cfg.ReceiveBytesPerSecond != 7 || !cfg.RequirePostQuantum {
		t.Fatalf("hy2.Config = %+v", cfg)
	}
	// A new engine asks for balanced obfuscation and passes the profile's
	// caches, the same for both starts of one profile.
	if cfg.Obfuscation != cover.Balanced || cfg.SessionCache == nil || cfg.TokenStore == nil ||
		cfg.SessionCache != got[2].SessionCache || cfg.TokenStore != got[2].TokenStore || cfg.SessionCache == got[0].SessionCache {
		t.Fatalf("hy2.Config obfuscation %v, caches %v %v", cfg.Obfuscation, cfg.SessionCache, cfg.TokenStore)
	}
}

func TestWriteBatchDropsAlwaysBlockedDestinations(t *testing.T) {
	udp := testUDP(50000, 443, []byte("payload"))
	allowed := [][]byte{
		testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, udp),
		testIPv6("fd12:3456:789a::2", "2606:4700:4700::1111", protocolUDP, udp),
	}
	var blocked [][]byte
	for _, address := range []string{"169.254.169.254", "127.0.0.1", "0.1.2.3", "224.0.0.251", "239.255.255.250", "255.255.255.255"} {
		blocked = append(blocked, testIPv4("198.18.0.7", address, protocolUDP, udp))
	}
	for _, address := range []string{"fe80::1", "::1", "::", "ff02::fb", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"} {
		blocked = append(blocked, testIPv6("fd12:3456:789a::2", address, protocolUDP, udp))
	}
	blocked = append(blocked, []byte{0x45, 0, 0}) // No readable destination.
	batch := encodeTestBatch(slices.Concat(blocked[:6], allowed, blocked[6:])...)

	for _, policy := range []packetPolicy{{}, {blockLAN: true}, {blockPlainDNS: true, filterInbound: true}} {
		engine, sink := NewEngine(), &recordingTunnel{}
		open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
		if err := engine.start(1280, policy, open); err != nil {
			t.Fatal(err)
		}
		if err := engine.WriteBatch(batch); err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(sink.packets, allowed, bytes.Equal) {
			t.Fatalf("policy %+v forwarded %x", policy, sink.packets)
		}
		engine.Stop()
	}
}

// queueTunnel delivers queued inbound packets and records outbound ones.
type queueTunnel struct {
	mu       sync.Mutex
	outbound [][]byte
	inbound  chan []byte
}

func newQueueTunnel() *queueTunnel { return &queueTunnel{inbound: make(chan []byte, 1024)} }

func (q *queueTunnel) WritePacket(packet []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.outbound = append(q.outbound, bytes.Clone(packet))
	return nil
}

func (q *queueTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case packet := <-q.inbound:
		return packet, nil
	}
}

func (q *queueTunnel) TryReadPacket() []byte {
	select {
	case packet := <-q.inbound:
		return packet
	default:
		return nil
	}
}

func (*queueTunnel) Close() error { return nil }

func TestReadBatchFiltersUnsolicitedPackets(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	outbound := testIPv4(local, remote, protocolUDP, testUDP(50000, 443, []byte("query")))
	reply := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, []byte("answer")))
	errorReply := testIPv4("192.0.2.1", local, protocolICMP, testICMP(3, 4, 1280, outbound[:28]))
	unsolicited := [][]byte{
		testIPv4(remote, local, protocolTCP, testTCP(443, 22, tcpSYN)),
		testIPv4(remote, local, protocolUDP, testUDP(443, 50001, nil)),
		testIPv4(remote, local, protocolICMP, testEcho(8, 1, 1)),
	}

	for _, test := range []struct {
		name   string
		policy packetPolicy
		want   [][]byte
	}{
		{"high security", packetPolicy{blockPlainDNS: true, filterInbound: true}, [][]byte{reply, errorReply}},
		{"normal", packetPolicy{}, [][]byte{unsolicited[0], reply, unsolicited[1], errorReply, unsolicited[2]}},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, tun := NewEngine(), newQueueTunnel()
			defer engine.Stop()
			open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
			if err := engine.start(1280, test.policy, open); err != nil {
				t.Fatal(err)
			}
			if err := engine.WriteBatch(encodeTestBatch(outbound)); err != nil {
				t.Fatal(err)
			}
			for _, packet := range [][]byte{unsolicited[0], reply, unsolicited[1], errorReply, unsolicited[2]} {
				tun.inbound <- packet
			}
			batch, err := engine.ReadBatch()
			if err != nil {
				t.Fatal(err)
			}
			if got := decodeTestBatch(t, batch); !slices.EqualFunc(got, test.want, bytes.Equal) {
				t.Fatalf("ReadBatch delivered %x, want %x", got, test.want)
			}
		})
	}
}

func TestReadBatchWaitsPastDroppedPackets(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	engine, tun := NewEngine(), newQueueTunnel()
	defer engine.Stop()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, packetPolicy{blockPlainDNS: true, filterInbound: true}, open); err != nil {
		t.Fatal(err)
	}
	if err := engine.WriteBatch(encodeTestBatch(testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil)))); err != nil {
		t.Fatal(err)
	}
	// Fill more than one poll budget with unsolicited packets.
	for port := range uint16(maxPolledPackets + 10) {
		tun.inbound <- testIPv4(remote, local, protocolUDP, testUDP(443, 1000+port, nil))
	}
	reply := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	read := make(chan []byte, 1)
	go func() {
		batch, err := engine.ReadBatch()
		if err != nil {
			batch = nil
		}
		read <- batch
	}()
	select {
	case batch := <-read:
		t.Fatalf("ReadBatch returned %x without an admitted packet", batch)
	case <-time.After(50 * time.Millisecond):
	}
	tun.inbound <- reply
	select {
	case batch := <-read:
		if got := decodeTestBatch(t, batch); len(got) != 1 || !bytes.Equal(got[0], reply) {
			t.Fatalf("ReadBatch delivered %x", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBatch did not deliver the reply")
	}

	// Stop unblocks a reader waiting behind dropped packets.
	failed := make(chan error, 1)
	go func() {
		_, err := engine.ReadBatch()
		failed <- err
	}()
	tun.inbound <- testIPv4(remote, local, protocolUDP, testUDP(443, 9, nil))
	engine.Stop()
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("ReadBatch returned a batch of dropped packets")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBatch did not unblock after Stop")
	}
}

func TestEngineInboundFilterConcurrentBatches(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	engine, tun := NewEngine(), newQueueTunnel()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, packetPolicy{blockPlainDNS: true, filterInbound: true}, open); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := engine.ReadBatch(); err != nil {
				return
			}
		}
	}()
	for i := range 200 {
		port := uint16(40000 + i%50)
		if err := engine.WriteBatch(encodeTestBatch(testIPv4(local, remote, protocolUDP, testUDP(port, 443, nil)))); err != nil {
			t.Fatal(err)
		}
		tun.inbound <- testIPv4(remote, local, protocolUDP, testUDP(443, port, nil))
	}
	engine.Stop()
	<-done
}

func TestMemoryLimitIsSetOnce(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
	open := func(context.Context) (packetTunnel, io.Closer, error) { return &recordingTunnel{}, nil, nil }

	first := NewEngine()
	defer first.Stop()
	if err := first.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	if limit := debug.SetMemoryLimit(-1); limit != memoryLimit {
		t.Fatalf("memory limit is %d after the first start, want %d", limit, memoryLimit)
	}
	// A limit chosen after the first start is kept.
	debug.SetMemoryLimit(64 << 20)
	second := NewEngine()
	defer second.Stop()
	if err := second.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	if limit := debug.SetMemoryLimit(-1); limit != 64<<20 {
		t.Fatalf("memory limit is %d after a later start, want it unchanged", limit)
	}
}

// costShaper records the cost switches the engine sets.
type costShaper struct {
	sync.Mutex
	lowData, expensive []bool
}

func (c *costShaper) TargetSize(_ cuventransport.Direction, _ cuventransport.Kind, minWire, _ int) int {
	return minWire
}
func (c *costShaper) SetLowDataMode(on bool) { c.Lock(); c.lowData = append(c.lowData, on); c.Unlock() }
func (c *costShaper) SetExpensivePath(on bool) {
	c.Lock()
	c.expensive = append(c.expensive, on)
	c.Unlock()
}
func (c *costShaper) Stats() shaping.ProvableStats { return shaping.ProvableStats{} }

// last returns the switches as last set; set is false when they were never set.
func (c *costShaper) last() (lowData, expensive, set bool) {
	c.Lock()
	defer c.Unlock()
	if len(c.lowData) == 0 || len(c.expensive) == 0 {
		return false, false, false
	}
	return c.lowData[len(c.lowData)-1], c.expensive[len(c.expensive)-1], true
}

// The shaper's cost switches follow the path: at start from the last report, then from each NetworkChanged.
func TestShaperFollowsPathCost(t *testing.T) {
	resetHint(t)
	shaper := &costShaper{}
	restore := newShaperPolicy
	newShaperPolicy = func() (cuventransport.SizePolicy, error) { return shaper, nil }
	t.Cleanup(func() { newShaperPolicy = restore })
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return &recordingTunnel{}, nil })

	NewEngine().NetworkChanged(true, "pdp_ip0", 3, int64(netpath.InterfaceCellular), netpath.FlagExpensive|netpath.FlagIPv4)
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 1); err != nil {
		t.Fatal(err)
	}
	if low, expensive, _ := shaper.last(); low || !expensive {
		t.Fatalf("at start: low data %v, expensive %v", low, expensive)
	}
	engine.NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagConstrained|netpath.FlagIPv4)
	if low, expensive, _ := shaper.last(); !low || expensive {
		t.Fatalf("after Low Data Mode: low data %v, expensive %v", low, expensive)
	}
	// A lost path keeps the switches until the next one is reported.
	engine.NetworkChanged(false, "", 0, 0, 0)
	if low, expensive, _ := shaper.last(); !low || expensive {
		t.Fatalf("after losing the path: low data %v, expensive %v", low, expensive)
	}
	engine.NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagIPv4)
	if low, expensive, _ := shaper.last(); low || expensive {
		t.Fatalf("on an unmetered path: low data %v, expensive %v", low, expensive)
	}
}

// In Low Data Mode the real shaper sends exactly the default draw: nothing is lengthened, and the meter finds the
// padding sent equal to the default padding.
func TestShaperLowDataModeIsDefaultPadding(t *testing.T) {
	resetHint(t)
	var sink wg.Config
	hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
		sink = cfg
		return &recordingTunnel{}, nil
	})
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 1); err != nil {
		t.Fatal(err)
	}
	shaper := sink.SizePolicy.(*shaping.Provable)
	send := func(n int) {
		for i := range n {
			shaper.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 60+i%1300, cuventransport.MaxDatagramSize)
		}
	}
	engine.NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagConstrained|netpath.FlagIPv4)
	send(20000)
	stats := engine.Stats()
	if stats.ChannelLengthened != 0 || stats.LengthEnvelopes != 20000 || stats.LengthPadding != stats.LengthDefaultPadding {
		t.Fatalf("Low Data Mode: %+v", stats)
	}
	// Off again, the channel lengthens; on again, it stops growing.
	engine.NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagIPv4)
	send(20000)
	lengthened := engine.Stats().ChannelLengthened
	if lengthened == 0 {
		t.Fatal("the channel lengthened nothing off Low Data Mode")
	}
	engine.NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagConstrained|netpath.FlagIPv4)
	send(20000)
	if got := engine.Stats().ChannelLengthened; got != lengthened {
		t.Fatalf("lengthened %d after Low Data Mode returned, was %d", got, lengthened)
	}
}

// A path reported while the tunnel is still opening reaches the shaper once the session is live.
func TestShaperTakesPathReportedDuringStart(t *testing.T) {
	resetHint(t)
	shaper := &costShaper{}
	restore := newShaperPolicy
	newShaperPolicy = func() (cuventransport.SizePolicy, error) { return shaper, nil }
	t.Cleanup(func() { newShaperPolicy = restore })
	opening, release := make(chan struct{}), make(chan struct{})
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) {
		close(opening)
		<-release
		return &recordingTunnel{}, nil
	})
	NewEngine().NetworkChanged(true, "en0", 1, int64(netpath.InterfaceWiFi), netpath.FlagIPv4)
	engine := NewEngine()
	defer engine.Stop()
	started := make(chan error, 1)
	go func() {
		started <- engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 1)
	}()
	<-opening
	engine.NetworkChanged(true, "pdp_ip0", 3, int64(netpath.InterfaceCellular), netpath.FlagConstrained|netpath.FlagExpensive|netpath.FlagIPv4)
	close(release)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if low, expensive, _ := shaper.last(); !low || !expensive {
		t.Fatalf("after a report during the handshake: low data %v, expensive %v", low, expensive)
	}
}

// Before any path report the shaper's switches are left alone; PathCostChanged reaches a live connection and the next
// start without a NetworkChanged.
func TestShaperPathCostChanged(t *testing.T) {
	resetHint(t)
	pathCost.Store(-1)
	shaper := &costShaper{}
	restore := newShaperPolicy
	newShaperPolicy = func() (cuventransport.SizePolicy, error) { return shaper, nil }
	t.Cleanup(func() { newShaperPolicy = restore })
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return &recordingTunnel{}, nil })

	engine := NewEngine()
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, set := shaper.last(); set {
		t.Fatal("the switches were set before any path report")
	}
	engine.PathCostChanged(netpath.FlagIPv4 | netpath.FlagExpensive)
	if got := pathCost.Load(); got != netpath.FlagExpensive {
		t.Fatalf("PathCostChanged kept bits other than the cost: %d", got)
	}
	engine.PathCostChanged(netpath.FlagConstrained | netpath.FlagIPv4)
	if low, expensive, set := shaper.last(); !set || !low || expensive {
		t.Fatalf("after PathCostChanged: low data %v, expensive %v, set %v", low, expensive, set)
	}
	engine.Stop()
	NewEngine().PathCostChanged(netpath.FlagExpensive)
	next := NewEngine()
	defer next.Stop()
	if err := next.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 1); err != nil {
		t.Fatal(err)
	}
	if low, expensive, _ := shaper.last(); low || !expensive {
		t.Fatalf("next start: low data %v, expensive %v", low, expensive)
	}
}

// W1's bound stays with the provable channel: on a path whose learned HTTPS/3 datagram limit is below 1452 no envelope
// of shaping 1 is smaller than its bucket floor, so none goes out unpadded.
func TestShaperKeepsBucketFloor(t *testing.T) {
	policy, err := selectSizePolicy(shapingNeural)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 1200
	for _, direction := range []cuventransport.Direction{cuventransport.ClientToServer, cuventransport.ServerToClient} {
		below := 0
		for round := range 50 {
			for minWire := 40; minWire <= limit; minWire++ {
				if got := policy.TargetSize(direction, cuventransport.Data, minWire, limit); got < shaping.BucketFloor(minWire, limit) || got > limit {
					if below++; below <= 5 {
						t.Errorf("direction %d round %d: envelope of %d bytes sent at %d, floor %d", direction, round, minWire, got, shaping.BucketFloor(minWire, limit))
					}
				}
			}
		}
		if below > 0 {
			t.Fatalf("direction %d: %d envelopes below the floor at limit %d", direction, below, limit)
		}
	}
}
