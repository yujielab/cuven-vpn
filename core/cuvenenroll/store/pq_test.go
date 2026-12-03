package store

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// pqWG is fakeWG with pre-shared keys: syncconf sets every peer's configured key, as the kernel does.
type pqWG struct {
	*fakeWG
	psks       map[string][]byte
	handshakes map[string]time.Time
	transfer   map[string]uint64 // bytes per peer, for PRIV-2's residue test
}

func (w *pqWG) SyncConf(ctx context.Context, stripped []byte) error {
	if err := w.fakeWG.SyncConf(ctx, stripped); err != nil {
		return err
	}
	conf, err := parseConf(stripped)
	if err != nil {
		return err
	}
	w.psks = map[string][]byte{}
	for _, peer := range conf.peers {
		key, _ := staticPSK(peer)
		w.psks[peer.publicKey] = key
	}
	return nil
}

// LatestHandshakes lists every peer on the interface, as wg show does: its time from handshakes, zero for none.
func (w *pqWG) LatestHandshakes(context.Context) (map[string]time.Time, error) {
	w.fakeWG.mu.Lock()
	defer w.fakeWG.mu.Unlock()
	out := map[string]time.Time{}
	for peer := range w.fakeWG.peers {
		out[peer] = w.handshakes[peer]
	}
	return out, nil
}

func (w *pqWG) PresharedKeys(context.Context) (map[string][]byte, error) {
	keys := map[string][]byte{}
	for peer, key := range w.psks {
		keys[peer] = bytes.Clone(key)
	}
	return keys, nil
}

// RemovePeer drops the peer's kernel state: its key, handshake time and transfer counter.
func (w *pqWG) RemovePeer(_ context.Context, peer string) error {
	w.fakeWG.mu.Lock()
	delete(w.fakeWG.peers, peer)
	w.fakeWG.mu.Unlock()
	delete(w.psks, peer)
	delete(w.handshakes, peer)
	delete(w.transfer, peer)
	return nil
}

func (w *pqWG) SetPresharedKey(_ context.Context, peer string, psk []byte) error {
	w.psks[peer] = bytes.Clone(psk)
	return nil
}

type pqFixture struct {
	*fixture
	wg     *pqWG
	server []byte // the server's public key
	peers  map[string]*ecdh.PrivateKey
	static map[string][]byte
}

// newPQFixture adds peers a and b (with static pre-shared keys) and c (without) to the server.
func newPQFixture(t *testing.T) *pqFixture {
	t.Helper()
	f := &pqFixture{fixture: newFixture(t), peers: map[string]*ecdh.PrivateKey{}, static: map[string][]byte{}}
	f.wg = &pqWG{fakeWG: f.fixture.wg, psks: map[string][]byte{}, handshakes: map[string]time.Time{},
		transfer: map[string]uint64{}}
	f.s = Open(Paths{Root: f.root}, f.wg, func() time.Time { return f.now })
	if err := os.MkdirAll(filepath.Join(f.root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	serverPriv, err := base64.StdEncoding.DecodeString(f.v["serverPrivateKey"])
	if err != nil {
		t.Fatal(err)
	}
	server, err := ecdh.X25519().NewPrivateKey(serverPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.server = server.PublicKey().Bytes()
	conf := f.read(relConf)
	for i, name := range []string{"a", "b", "c"} {
		key, _ := ecdh.X25519().GenerateKey(rand.Reader)
		f.peers[name] = key
		pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		conf += fmt.Sprintf("\n[Peer]\n# Client = %s\nPublicKey = %s\n", name, pub)
		if name != "c" {
			psk := bytes.Repeat([]byte{byte(i + 1)}, 32)
			f.static[name] = psk
			conf += "PresharedKey = " + base64.StdEncoding.EncodeToString(psk) + "\n"
		}
		conf += fmt.Sprintf("AllowedIPs = 10.66.66.%d/32\n", i+2)
		f.wg.handshakes[pub] = f.now
	}
	f.write(relConf, conf)
	if err := f.s.syncConf(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *pqFixture) pub(name string) string {
	return base64.StdEncoding.EncodeToString(f.peers[name].PublicKey().Bytes())
}

func (f *pqFixture) dh(name string) []byte {
	dh, err := pqpsk.DH(f.peers[name].Bytes(), f.server)
	if err != nil {
		f.t.Fatal(err)
	}
	return dh
}

// rotate runs one rotation of name through the store and returns the client's PSK' and the refusal.
func (f *pqFixture) rotate(name string, ekm []byte) ([]byte, string) {
	f.t.Helper()
	var device [32]byte
	copy(device[:], f.peers[name].PublicKey().Bytes())
	rotation, err := pqpsk.NewRotation(device, f.dh(name), ekm)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := pqpsk.ParseRequest(rotation.Body())
	if err != nil {
		f.t.Fatal(err)
	}
	ct, refused := f.s.PQ(f.t.Context(), req, bytes.Repeat([]byte{9}, 32))
	if refused != "" {
		return nil, refused
	}
	psk, err := rotation.Finish(ct, f.static[name], f.dh(name))
	if err != nil {
		f.t.Fatal(err)
	}
	return psk, ""
}

func TestStorePQRotation(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	for _, name := range []string{"a", "c"} {
		psk, refused := f.rotate(name, ekm)
		if refused != "" {
			t.Fatalf("%s: refused %s", name, refused)
		}
		if !bytes.Equal(f.wg.psks[f.pub(name)], psk) || bytes.Equal(psk, f.static[name]) {
			t.Fatalf("%s: the kernel's key is not the client's PSK'", name)
		}
	}
	// At most pqRotateBurst rotations per peer per minute.
	for range pqRotateBurst - 1 {
		if _, refused := f.rotate("a", ekm); refused != "" {
			t.Fatalf("rotation within the burst: %q", refused)
		}
	}
	if _, refused := f.rotate("a", ekm); refused != PQRefusedRate {
		t.Fatalf("rotation beyond the burst: %q", refused)
	}
	f.now = f.now.Add(61 * time.Second)
	if _, refused := f.rotate("a", ekm); refused != "" {
		t.Fatalf("rotation after a minute: %q", refused)
	}
	// The rate file names no key.
	data, err := os.ReadFile(filepath.Join(f.root, relPQRate))
	if err != nil || bytes.Contains(data, []byte(f.pub("a"))) {
		t.Fatalf("rate file %q, %v", data, err)
	}
}

func TestStorePQRefusals(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	var device [32]byte
	copy(device[:], f.peers["a"].PublicKey().Bytes())
	// A proof made with another connection's exporter.
	rotation, _ := pqpsk.NewRotation(device, f.dh("a"), bytes.Repeat([]byte{8}, 32))
	req, _ := pqpsk.ParseRequest(rotation.Body())
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != PQRefusedProof {
		t.Fatalf("wrong exporter: %q", refused)
	}
	// A proof made with another device's key.
	rotation, _ = pqpsk.NewRotation(device, f.dh("b"), ekm)
	req, _ = pqpsk.ParseRequest(rotation.Body())
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != PQRefusedProof {
		t.Fatalf("wrong key: %q", refused)
	}
	// A device that is not a peer.
	stranger, _ := ecdh.X25519().GenerateKey(rand.Reader)
	copy(device[:], stranger.PublicKey().Bytes())
	dh, _ := pqpsk.DH(stranger.Bytes(), f.server)
	rotation, _ = pqpsk.NewRotation(device, dh, ekm)
	req, _ = pqpsk.ParseRequest(rotation.Body())
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != PQRefusedUnknown {
		t.Fatalf("stranger: %q", refused)
	}
	// A WireGuard without pre-shared key access.
	plain := Open(Paths{Root: f.root}, f.fixture.wg, func() time.Time { return f.now })
	if _, refused := plain.PQ(t.Context(), req, ekm); refused != PQRefusedUnavailable {
		t.Fatalf("no setter: %q", refused)
	}
	if f.wg.psks[f.pub("a")] == nil || !bytes.Equal(f.wg.psks[f.pub("a")], f.static["a"]) {
		t.Fatal("a refused request changed a key")
	}
}

// TestStorePQRevert: a revert restores the static key; a request also restores the static key of every other
// peer that runs on a rotated key without a handshake for five minutes.
func TestStorePQRevert(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	if _, refused := f.rotate("a", ekm); refused != "" {
		t.Fatal(refused)
	}
	if _, refused := f.rotate("b", ekm); refused != "" {
		t.Fatal(refused)
	}
	var device [32]byte
	copy(device[:], f.peers["a"].PublicKey().Bytes())
	body, _ := pqpsk.RevertRequest(device, f.dh("a"), ekm)
	req, _ := pqpsk.ParseRequest(body)
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != "" {
		t.Fatal(refused)
	}
	if !bytes.Equal(f.wg.psks[f.pub("a")], f.static["a"]) {
		t.Fatal("revert did not restore the static key")
	}
	if bytes.Equal(f.wg.psks[f.pub("b")], f.static["b"]) {
		t.Fatal("b, with a recent handshake, was reverted")
	}
	// b goes quiet for six minutes; the next request of anyone reverts it.
	f.now = f.now.Add(6 * time.Minute)
	f.wg.handshakes[f.pub("a")] = f.now
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != "" {
		t.Fatal(refused)
	}
	if !bytes.Equal(f.wg.psks[f.pub("b")], f.static["b"]) {
		t.Fatal("a stale rotated key was not reverted")
	}
}

// TestStorePQSyncConfKeepsRotated: an enrollment's syncconf, which sets every configured static key, keeps the
// rotated keys.
func TestStorePQSyncConfKeepsRotated(t *testing.T) {
	f := newPQFixture(t)
	psk, refused := f.rotate("a", bytes.Repeat([]byte{9}, 32))
	if refused != "" {
		t.Fatal(refused)
	}
	if err := f.s.syncConf(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.wg.psks[f.pub("a")], psk) {
		t.Fatal("syncconf reset a rotated key")
	}
	if !bytes.Equal(f.wg.psks[f.pub("b")], f.static["b"]) {
		t.Fatal("syncconf changed an unrotated key")
	}
}

// TestStorePQFreshRotationKept: another device's request does not revert a key rotated moments ago whose device
// has not completed its handshake yet (after a server reboot, no peer has one).
func TestStorePQFreshRotationKept(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	f.wg.handshakes[f.pub("a")] = time.Time{}
	psk, refused := f.rotate("a", ekm)
	if refused != "" {
		t.Fatal(refused)
	}
	f.now = f.now.Add(30 * time.Second)
	if _, refused := f.rotate("b", ekm); refused != "" {
		t.Fatal(refused)
	}
	if !bytes.Equal(f.wg.psks[f.pub("a")], psk) {
		t.Fatal("another device's request reverted a fresh rotation")
	}
	// Once stale (no handshake within pqStaleAfter of the rotation), it is restored.
	f.now = f.now.Add(6 * time.Minute)
	if _, refused := f.rotate("b", ekm); refused != "" {
		t.Fatal(refused)
	}
	if !bytes.Equal(f.wg.psks[f.pub("a")], f.static["a"]) {
		t.Fatal("a stale rotation was kept")
	}
}

// TestStorePQRevertLimited: reverts are bounded like rotations.
func TestStorePQRevertLimited(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	var device [32]byte
	copy(device[:], f.peers["a"].PublicKey().Bytes())
	body, _ := pqpsk.RevertRequest(device, f.dh("a"), ekm)
	req, _ := pqpsk.ParseRequest(body)
	for range pqRotateBurst {
		if _, refused := f.s.PQ(t.Context(), req, ekm); refused != "" {
			t.Fatal(refused)
		}
	}
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != PQRefusedRate {
		t.Fatalf("revert beyond the burst: %q", refused)
	}
	if refused := f.s.PQPrecheck(req, bytes.Repeat([]byte{8}, 32)); refused != PQRefusedProof {
		t.Fatalf("precheck with another exporter: %q", refused)
	}
}

// TestStorePQRateRefusalChangesNothing: a request past the burst is refused by the lock-free precheck too, and
// under the lock it writes no event and runs no stale sweep.
func TestStorePQRateRefusalChangesNothing(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	for range pqRotateBurst {
		if _, refused := f.rotate("a", ekm); refused != "" {
			t.Fatal(refused)
		}
	}
	// b holds a key other than its static one, with no handshake and no recent rotation: the stale sweep of a
	// served request would restore it.
	rotatedB := bytes.Repeat([]byte{0x5a}, 32)
	f.wg.psks[f.pub("b")] = rotatedB
	f.wg.handshakes[f.pub("b")] = time.Time{}
	var device [32]byte
	copy(device[:], f.peers["a"].PublicKey().Bytes())
	rotation, err := pqpsk.NewRotation(device, f.dh("a"), ekm)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := pqpsk.ParseRequest(rotation.Body())
	if refused := f.s.PQPrecheck(req, ekm); refused != PQRefusedRate {
		t.Fatalf("precheck past the burst: %q", refused)
	}
	before, _ := os.ReadFile(filepath.Join(f.root, relPQRate))
	if _, refused := f.s.PQ(t.Context(), req, ekm); refused != PQRefusedRate {
		t.Fatalf("past the burst: %q", refused)
	}
	after, _ := os.ReadFile(filepath.Join(f.root, relPQRate))
	if !bytes.Equal(before, after) {
		t.Fatal("a refused request wrote the event log")
	}
	if !bytes.Equal(f.wg.psks[f.pub("b")], rotatedB) {
		t.Fatal("a refused request ran the stale sweep")
	}
}

// TestStorePQRevertAll restores every rotated peer, fresh or not, and leaves the others as they are.
func TestStorePQRevertAll(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	for _, name := range []string{"a", "c"} {
		if _, refused := f.rotate(name, ekm); refused != "" {
			t.Fatal(refused)
		}
	}
	restored, refused := f.s.PQRevertAll(t.Context())
	if refused != "" || restored != 2 {
		t.Fatalf("restored %d, %q", restored, refused)
	}
	for _, name := range []string{"a", "b"} {
		if !bytes.Equal(f.wg.psks[f.pub(name)], f.static[name]) {
			t.Fatalf("%s not on its configured key", name)
		}
	}
	if f.wg.psks[f.pub("c")] != nil {
		t.Fatal("c, configured without a key, kept a rotated one")
	}
	if restored, _ := f.s.PQRevertAll(t.Context()); restored != 0 {
		t.Fatal("not idempotent")
	}
}
