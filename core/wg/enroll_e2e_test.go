package wg_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/enrollclient"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const (
	// e2eEnrollCodeEnvironment holds a multi-device code printed by
	// "cuvenctl code add NAME --payload-only".
	e2eEnrollCodeEnvironment = "CUVEN_E2E_ENROLL_CODE"
	// e2eDeviceDirEnvironment is a 0700 directory where the test keeps the
	// devices a and b: a.key and b.key (device private keys), a.name and
	// b.name, and a.payload and b.payload ("wg" payloads of the results).
	e2eDeviceDirEnvironment = "CUVEN_E2E_DEVICE_DIR"
	// e2eEnrollExpectEnvironment is "enroll" (the default), "existing",
	// "device-revoked" or "code-revoked".
	e2eEnrollExpectEnvironment = "CUVEN_E2E_ENROLL_EXPECT"
)

// TestVPSEnrollEndToEnd registers devices with a multi-device code of a
// server set up by scripts/vps/cuven-install.sh. It runs only when
// CUVEN_E2E_ENROLL_CODE holds the code.
//
// CUVEN_E2E_ENROLL_EXPECT selects the check:
//   - enroll: devices a and b register at once, both new and distinct; a
//     registers again and gets the same registration; a third device finds
//     the code full; then a and b connect at the same time and each pings the
//     server and fetches the decoy through its own tunnel;
//   - existing: a and b register again and keep their names;
//   - device-revoked: a is refused as revoked, b registers again;
//   - code-revoked: a, b and a new device are refused: the code was revoked.
//
// CUVEN_E2E_CARRIER (auto, https3 or tcp) selects the connections.
func TestVPSEnrollEndToEnd(t *testing.T) {
	text := strings.TrimSpace(os.Getenv(e2eEnrollCodeEnvironment))
	if text == "" {
		t.Skip("set " + e2eEnrollCodeEnvironment + " to a multi-device code of a server installed by scripts/vps to run this test")
	}
	code, err := cuvenpayload.DecodeEnroll(text)
	if err != nil {
		// Decode errors never contain field values.
		t.Fatalf("decode %s: %v", e2eEnrollCodeEnvironment, err)
	}
	dir := os.Getenv(e2eDeviceDirEnvironment)
	if info, err := os.Stat(dir); dir == "" || err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("%s must name a directory with mode 0700", e2eDeviceDirEnvironment)
	}
	transport := enrollclient.TransportAuto
	switch carrier := os.Getenv(e2eCarrierEnvironment); carrier {
	case "", "auto":
	case "https3":
		transport = enrollclient.TransportQUIC
	case "tcp":
		transport = enrollclient.TransportTCP
	default:
		t.Fatalf("%s must be auto, https3 or tcp, not %q", e2eCarrierEnvironment, carrier)
	}
	// EnrollPayload.String leaves out the code secret.
	t.Logf("code: %v", code)
	e := &enrollE2E{code: code, dir: dir, transport: transport}

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	switch expect := os.Getenv(e2eEnrollExpectEnvironment); expect {
	case "", "enroll":
		e.testEnroll(t, ctx)
	case "existing":
		e.testExisting(t, ctx, "a")
		e.testExisting(t, ctx, "b")
	case "device-revoked":
		e.expectRefused(t, ctx, e.load(t, "a"), cuvenenroll.ErrDeviceRevoked)
		e.testExisting(t, ctx, "b")
	case "code-revoked":
		for _, device := range []e2eDevice{e.load(t, "a"), e.load(t, "b"), newE2EDevice(t)} {
			e.expectRefused(t, ctx, device, cuvenenroll.ErrRevoked)
		}
	default:
		t.Fatalf("%s must be enroll, existing, device-revoked or code-revoked, not %q", e2eEnrollExpectEnvironment, expect)
	}
}

type enrollE2E struct {
	code      cuvenpayload.EnrollPayload
	dir       string
	transport enrollclient.Transport
}

// e2eDevice is a device's own X25519 key, as the app keeps it in the keychain.
type e2eDevice struct {
	private, public []byte
}

func newE2EDevice(t *testing.T) e2eDevice {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return e2eDevice{private: key.Bytes(), public: key.PublicKey().Bytes()}
}

func (e *enrollE2E) path(name string) string { return filepath.Join(e.dir, name) }

func (e *enrollE2E) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(e.path(name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *enrollE2E) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(e.path(name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return strings.TrimSpace(string(data))
}

// load reads a device saved by the enroll step.
func (e *enrollE2E) load(t *testing.T, name string) e2eDevice {
	t.Helper()
	private, err := base64.StdEncoding.DecodeString(e.read(t, name+".key"))
	if err != nil {
		t.Fatalf("%s.key is not base64", name)
	}
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		t.Fatalf("%s.key: %v", name, err)
	}
	return e2eDevice{private: private, public: key.PublicKey().Bytes()}
}

// enroll registers a device the way the app does: the device key stays here,
// and only the derived proof and seal keys go to the client.
func (e *enrollE2E) enroll(t *testing.T, ctx context.Context, d e2eDevice) (enrollclient.Result, error) {
	t.Helper()
	secret, err := base64.StdEncoding.DecodeString(e.code.CodeSecret)
	if err != nil {
		t.Fatal("the code secret is not base64")
	}
	keys, err := cuvenenroll.DeriveCode(secret)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := base64.StdEncoding.DecodeString(e.code.PeerPublicKey)
	if err != nil {
		t.Fatal("the server key is not base64")
	}
	dh, err := cuvenenroll.DH(d.private, serverKey)
	if err != nil {
		t.Fatalf("key agreement with the server key: %v", err)
	}
	proofKey, sealKey, err := cuvenenroll.SessionKeys(dh, keys.EnrollKey)
	if err != nil {
		t.Fatal(err)
	}
	params := enrollclient.Params{
		Host: netip.MustParseAddr(e.code.Host), Port: uint16(e.code.Port), ServerName: e.code.ServerName,
		CodeRelayKey: keys.RelayKey, DevicePublicKey: d.public, ProofKey: proofKey, SealKey: sealKey,
		Model: "other", Transport: e.transport,
	}
	if e.code.CertificatePin != "" {
		if params.Pin, err = hex.DecodeString(e.code.CertificatePin); err != nil {
			t.Fatal("the code's pin is not hexadecimal")
		}
	}
	return enrollclient.Enroll(ctx, params)
}

func (e *enrollE2E) mustEnroll(t *testing.T, ctx context.Context, d e2eDevice, wantNew bool) cuvenenroll.Registration {
	t.Helper()
	result, err := e.enroll(t, ctx, d)
	if err != nil {
		// Enrollment errors hold only their code.
		t.Fatalf("enroll: %v", err)
	}
	if result.New != wantNew {
		t.Fatalf("enroll: new = %v, want %v", result.New, wantNew)
	}
	t.Logf("registered as %s (new %v)", result.Registration.Name, result.New)
	return result.Registration
}

func (e *enrollE2E) expectRefused(t *testing.T, ctx context.Context, d e2eDevice, want cuvenenroll.ErrorCode) {
	t.Helper()
	_, err := e.enroll(t, ctx, d)
	var enrollErr *cuvenenroll.Error
	if !errors.As(err, &enrollErr) || enrollErr.Code != want {
		t.Fatalf("enroll: %v, want %s", err, want)
	}
	t.Logf("refused as expected: %v", err)
}

// payload is the ordinary "wg" payload of a registration, as the app saves it.
func (e *enrollE2E) payload(t *testing.T, d e2eDevice, r cuvenenroll.Registration) cuvenpayload.Payload {
	t.Helper()
	p := cuvenpayload.Payload{
		Version: cuvenpayload.Version, Type: cuvenpayload.TypeWireGuard, Name: r.Name, Host: e.code.Host, Port: e.code.Port,
		ServerName: e.code.ServerName, CertificatePin: e.code.CertificatePin,
		PrivateKey: base64.StdEncoding.EncodeToString(d.private), PeerPublicKey: e.code.PeerPublicKey,
		PresharedKey: base64.StdEncoding.EncodeToString(r.PresharedKey), RelayKey: base64.StdEncoding.EncodeToString(r.RelayKey),
	}
	for _, address := range r.Addresses {
		p.Addresses = append(p.Addresses, address.String())
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the registration does not make a valid payload: %v", err)
	}
	return p
}

func sameRegistration(a, b cuvenenroll.Registration) bool {
	return a.Name == b.Name && slices.Equal(a.Addresses, b.Addresses) &&
		bytes.Equal(a.PresharedKey, b.PresharedKey) && bytes.Equal(a.RelayKey, b.RelayKey)
}

func (e *enrollE2E) testEnroll(t *testing.T, ctx context.Context) {
	devices := map[string]e2eDevice{"a": newE2EDevice(t), "b": newE2EDevice(t)}
	registrations := map[string]cuvenenroll.Registration{}
	var mu sync.Mutex
	t.Run("two devices at once", func(t *testing.T) {
		for _, name := range []string{"a", "b"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := e.mustEnroll(t, ctx, devices[name], true)
				mu.Lock()
				registrations[name] = r
				mu.Unlock()
			})
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	a, b := registrations["a"], registrations["b"]
	if a.Name == b.Name || slices.ContainsFunc(a.Addresses, func(p netip.Prefix) bool { return slices.Contains(b.Addresses, p) }) {
		t.Fatalf("the devices share a name or an address: %s %v, %s %v", a.Name, a.Addresses, b.Name, b.Addresses)
	}
	payloads := map[string]cuvenpayload.Payload{}
	for name, d := range devices {
		r := registrations[name]
		payloads[name] = e.payload(t, d, r)
		text, err := cuvenpayload.Encode(payloads[name])
		if err != nil {
			t.Fatal(err)
		}
		e.write(t, name+".key", base64.StdEncoding.EncodeToString(d.private)+"\n")
		e.write(t, name+".name", r.Name+"\n")
		e.write(t, name+".payload", text+"\n")
	}

	t.Run("register again", func(t *testing.T) {
		if again := e.mustEnroll(t, ctx, devices["a"], false); !sameRegistration(again, a) {
			t.Fatal("a registration again gave other values")
		}
	})
	t.Run("full", func(t *testing.T) {
		e.expectRefused(t, ctx, newE2EDevice(t), cuvenenroll.ErrFull)
	})

	// Both devices connect at the same time from this host.
	tunnels := map[string]*wg.Tunnel{}
	for _, name := range []string{"a", "b"} {
		config, err := e2eConfig(payloads[name])
		if err != nil {
			t.Fatal(err)
		}
		options, err := e2eOptionsFromEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		options.apply(&config)
		tunnels[name] = openE2ETunnel(t, ctx, config)
		defer tunnels[name].Close()
	}
	t.Run("both connected", func(t *testing.T) {
		for _, name := range []string{"a", "b"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				payload, tunnel := payloads[name], tunnels[name]
				source := netip.MustParsePrefix(payload.Addresses[0]).Addr()
				pingThroughTunnel(t, ctx, tunnel, source, e2eServer4)
				target := netip.AddrPortFrom(e2eServer4, uint16(payload.Port))
				fetchDecoy(t, dialThroughTunnel(t, ctx, tunnel, source, target), payload)
			})
		}
	})
}

// testExisting registers a saved device again: it must keep its name.
func (e *enrollE2E) testExisting(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	r := e.mustEnroll(t, ctx, e.load(t, name), false)
	if want := e.read(t, name+".name"); r.Name != want {
		t.Fatalf("%s registered again as %s, want %s", name, r.Name, want)
	}
}
