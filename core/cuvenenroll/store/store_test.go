package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// ---- fixtures --------------------------------------------------------------

// vectors is ../testdata/vectors.json.
type vectors map[string]string

func loadVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v vectors) bytes(t testing.TB, name string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.Strict().DecodeString(v[name])
	if err != nil || len(decoded) == 0 {
		t.Fatalf("vector %s: %v", name, err)
	}
	return decoded
}

// fakeWG is an interface wg-cuven in memory: syncconf sets its peers.
type fakeWG struct {
	mu       sync.Mutex
	up       bool
	failSync bool
	stripped []byte
	peers    map[string][]netip.Prefix
	syncs    int
}

func newFakeWG() *fakeWG { return &fakeWG{up: true, peers: map[string][]netip.Prefix{}} }

func (f *fakeWG) Up(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.up, nil
}

func (f *fakeWG) SyncConf(_ context.Context, stripped []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSync {
		return errors.New("fake syncconf failure")
	}
	conf, err := parseConf(stripped)
	if err != nil {
		return err
	}
	f.syncs++
	f.stripped = bytes.Clone(stripped)
	f.peers = map[string][]netip.Prefix{}
	for _, p := range conf.peers {
		f.peers[p.publicKey] = p.allowedIPs
	}
	return nil
}

func (f *fakeWG) AllowedIPs(context.Context) ([]netip.Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []netip.Prefix
	for _, prefixes := range f.peers {
		list = append(list, prefixes...)
	}
	return list, nil
}

func (f *fakeWG) LatestHandshakes(context.Context) (map[string]time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	handshakes := map[string]time.Time{}
	for key := range f.peers {
		handshakes[key] = time.Time{}
	}
	return handshakes, nil
}

var testNow = time.Date(2026, 12, 1, 18, 40, 0, 0, time.UTC)

const testConfHead = `# Managed by Cuven (cuven-install.sh and cuvenctl). Add and remove peers with cuvenctl.
[Interface]
PrivateKey = %s
Address = 10.66.66.1/24, fd66:66::1/64
ListenPort = 51820
MTU = 1280
# NAT, forwarding and a drop rule for UDP 51820 from outside loopback, so only the relay reaches WireGuard.
PostUp = /usr/local/sbin/cuvenctl firewall-up
PostDown = /usr/local/sbin/cuvenctl firewall-down
`

type fixture struct {
	t     *testing.T
	v     vectors
	root  string
	wg    *fakeWG
	s     *Store
	now   time.Time
	codes map[string][]byte // code name -> secret
}

// newFixture installs a server state with code "family" (the vector's code
// secret, open, max 5, window 7 days) below a temporary root.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, v: loadVectors(t), root: t.TempDir(), wg: newFakeWG(), now: testNow, codes: map[string][]byte{}}
	for _, dir := range []string{"etc/cuven", "etc/wireguard"} {
		if err := os.MkdirAll(filepath.Join(f.root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.write(relConf, fmt.Sprintf(testConfHead, f.v["serverPrivateKey"]))
	f.write(relClients, clientsHeader)
	f.write(relRelayKeys, relayKeysHeader)
	f.write(relEnrollKeys, enrollKeysHeader)
	f.write(relRevoked, revokedHeader)
	f.write(relCodes, codesHeader)
	f.s = Open(Paths{Root: f.root}, f.wg, func() time.Time { return f.now })
	f.addCode("family", f.v.bytes(t, "codeSecret"), 5, f.now.Add(7*24*time.Hour))
	return f
}

func (f *fixture) write(rel, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, rel), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) read(rel string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, rel))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *fixture) addCode(name string, secret []byte, max int, until time.Time) {
	f.t.Helper()
	keys, err := cuvenenroll.DeriveCode(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	f.codes[name] = secret
	untilText := "-"
	if !until.IsZero() {
		untilText = until.Format(timeLayout)
	}
	f.write(relCodes, f.read(relCodes)+fmt.Sprintf("%s\topen\t%d\t0\t%s\t%s\t%s\n", name, max, untilText,
		f.now.Format(timeLayout), base64.StdEncoding.EncodeToString(secret)))
	f.write(relEnrollKeys, f.read(relEnrollKeys)+base64.StdEncoding.EncodeToString(keys.RelayKey)+" # "+name+"\n")
}

// snapshot returns every file below etc/.
func (f *fixture) snapshot() map[string]string {
	f.t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(filepath.Join(f.root, "etc"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[strings.TrimPrefix(path, f.root)] = string(data)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return files
}

func (f *fixture) sameFiles(before map[string]string, context string) {
	f.t.Helper()
	after := f.snapshot()
	for path, content := range before {
		if after[path] != content {
			f.t.Fatalf("%s: %s changed", context, path)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok && !strings.HasSuffix(path, "/lock") {
			f.t.Fatalf("%s: %s appeared", context, path)
		}
	}
}

// device is a test device with its own X25519 key.
type device struct {
	private, public []byte
}

func newDevice(t testing.TB) device {
	t.Helper()
	private := make([]byte, 32)
	if _, err := rand.Read(private); err != nil {
		t.Fatal(err)
	}
	public, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return device{private: private, public: public}
}

// sessionKeys derives the device's proof and seal keys for a code.
func (f *fixture) sessionKeys(d device, secret []byte) (cuvenenroll.CodeKeys, []byte, []byte) {
	f.t.Helper()
	keys, err := cuvenenroll.DeriveCode(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	dh, err := cuvenenroll.DH(d.private, f.v.bytes(f.t, "serverPublicKey"))
	if err != nil {
		f.t.Fatal(err)
	}
	proofKey, sealKey, err := cuvenenroll.SessionKeys(dh, keys.EnrollKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return keys, proofKey, sealKey
}

func (f *fixture) request(d device, codeName string) (cuvenenroll.HelperRequest, []byte) {
	f.t.Helper()
	keys, proofKey, sealKey := f.sessionKeys(d, f.codes[codeName])
	x := make([]byte, 32)
	if _, err := rand.Read(x); err != nil {
		f.t.Fatal(err)
	}
	return cuvenenroll.HelperRequest{
		KID: keys.KID, X: x, DK: d.public, Model: "iPhone", Proof: cuvenenroll.Proof(proofKey, keys.KID, x, d.public, "iPhone"),
	}, sealKey
}

// enroll registers d with a code and opens the answer.
func (f *fixture) enroll(d device, codeName string) (cuvenenroll.HelperResponse, cuvenenroll.Registration) {
	f.t.Helper()
	req, sealKey := f.request(d, codeName)
	resp := f.s.Enroll(context.Background(), req)
	if !resp.OK {
		return resp, cuvenenroll.Registration{}
	}
	r, err := cuvenenroll.Open(sealKey, req.KID, req.X, req.DK, resp.Sealed)
	if err != nil {
		f.t.Fatalf("open the sealed answer: %v", err)
	}
	return resp, r
}

func (f *fixture) mustEnroll(d device, codeName string, wantNew bool) cuvenenroll.Registration {
	f.t.Helper()
	resp, r := f.enroll(d, codeName)
	if !resp.OK || resp.New != wantNew {
		f.t.Fatalf("enroll: %+v, want ok and new=%v", resp, wantNew)
	}
	return r
}

func (f *fixture) code(name string) *code {
	f.t.Helper()
	codes, err := parseCodes([]byte(f.read(relCodes)))
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range codes {
		if c.name == name {
			return c
		}
	}
	return nil
}

// legacyClient appends a single-device client at host n, as cuvenctl
// add-client writes it (5 columns).
func (f *fixture) legacyClient(name string, n int) string {
	f.t.Helper()
	d := newDevice(f.t)
	public := base64.StdEncoding.EncodeToString(d.public)
	psk := base64.StdEncoding.EncodeToString(newDevice(f.t).private)
	f.write(relConf, f.read(relConf)+fmt.Sprintf("\n[Peer]\n# Client = %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.66.66.%d/32, fd66:66::%d/128\n",
		name, public, psk, n, n))
	f.write(relClients, f.read(relClients)+fmt.Sprintf("%s\t%s\t10.66.66.%d\tfd66:66::%d\t2026-11-30T10:00:00Z\n", name, public, n, n))
	f.write(relRelayKeys, f.read(relRelayKeys)+base64.StdEncoding.EncodeToString(newDevice(f.t).private)+" # "+name+"\n")
	return public
}

// ---- tests -----------------------------------------------------------------

func TestFormatsRoundTrip(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	codes := codesHeader + "family\topen\t5\t3\t2026-12-08T18:40:00Z\t2026-12-01T18:40:00Z\t" + secret + "\n" +
		"office\tclosed\t3\t3\t-\t2026-11-01T09:00:00Z\t" + secret[:42] + "Q=\n"
	parsed, err := parseCodes([]byte(codes))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(formatCodes(parsed)); got != codes {
		t.Fatalf("codes round trip:\n%s\nwant\n%s", got, codes)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	clients := clientsHeader +
		"iphone\t" + key + "\t10.66.66.2\t-\t2026-11-30T10:00:00Z\n" +
		"family.1\t" + secret + "\t10.66.66.3\tfd66:66::3\t2026-11-30T18:41:11Z\tfamily\tiPhone\n"
	f, err := parseClients([]byte(clients))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(f.format(nil)); got != clients {
		t.Fatalf("clients round trip:\n%s", got)
	}
	if f.rows[0].code != "-" || f.rows[0].model != "-" || f.rows[0].ipv6.IsValid() || f.rows[1].code != "family" {
		t.Fatalf("legacy row read as %+v", *f.rows[0])
	}
	if got := string(f.format(map[string]bool{"iphone": true})); strings.Contains(got, "iphone") || !strings.Contains(got, "family.1") {
		t.Fatalf("remove: %s", got)
	}
	revoked := revokedHeader + key + "\tfamily\tfamily.2\t2026-12-01T18:40:00Z\n"
	list, err := parseRevoked([]byte(revoked))
	if err != nil || string(formatRevoked(list)) != revoked {
		t.Fatalf("revoked round trip: %v", err)
	}
	keys := relayKeysHeader + key + " # iphone\n\n" + secret + " # family.1\n"
	kf, err := parseKeyFile("relay-keys", relayKeysHeader, []byte(keys))
	if err != nil || string(kf.format(nil)) != keys || len(kf.entries) != 2 || kf.byName("family.1") == nil {
		t.Fatalf("relay-keys round trip: %v", err)
	}
	if got := string(kf.format(map[string]bool{"iphone": true})); got != relayKeysHeader+"\n"+secret+" # family.1\n" {
		t.Fatalf("relay-keys remove: %q", got)
	}

	for _, bad := range []string{
		"family\topen\t5\t3\t-\t2026-12-01T18:40:00Z",                                               // 6 fields
		"fa.mily\topen\t5\t3\t-\t2026-12-01T18:40:00Z\t" + secret,                                   // name
		"family\tOpen\t5\t3\t-\t2026-12-01T18:40:00Z\t" + secret,                                    // state
		"family\topen\t0\t0\t-\t2026-12-01T18:40:00Z\t" + secret,                                    // max
		"family\topen\t254\t0\t-\t2026-12-01T18:40:00Z\t" + secret,                                  // max
		"family\topen\t05\t0\t-\t2026-12-01T18:40:00Z\t" + secret,                                   // leading zero
		"family\topen\t5\t0\t2026-12-08\t2026-12-01T18:40:00Z\t" + secret,                           // until
		"family\topen\t5\t0\t-\t2026-12-01T18:40:00+01:00\t" + secret,                               // not UTC
		"family\topen\t5\t0\t-\t2026-12-01T18:40:00Z\t" + secret[:43],                               // secret
		"family\topen\t5\t0\t-\t2026-12-01T18:40:00Z\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // zero secret
	} {
		if _, err := parseCodes([]byte(codesHeader + bad + "\n")); err == nil || !strings.Contains(err.Error(), "codes line 2") {
			t.Errorf("codes row %q: %v", bad, err)
		} else if strings.Contains(err.Error(), secret) {
			t.Error("an error shows the secret")
		}
	}
	for _, bad := range []string{
		"iphone\t" + key + "\t10.66.66.2",
		"iphone\t" + key + "\tfd66:66::2\t-\tx",
		"iphone\t" + key + "\t10.66.66.2\t10.66.66.3\tx",
		"iph one\t" + key + "\t10.66.66.2\t-\tx",
		"iphone\t" + key + "\t10.66.66.2\t-\tx\tfam.ily",
		"iphone\t" + key + "\t10.66.66.2\t-\tx\tfamily\tAndroid",
		"iphone\t" + key[:43] + "\t10.66.66.2\t-\tx",
		"iphone\t" + key + "\t10.66.66.2\t-\tx\n" + "iphone\t" + secret + "\t10.66.66.3\t-\tx",
	} {
		if _, err := parseClients([]byte(clientsHeader + bad + "\n")); err == nil {
			t.Errorf("clients row %q accepted", bad)
		}
	}
	if _, err := parseKeyFile("relay-keys", relayKeysHeader, []byte("not-a-key # x\n")); err == nil ||
		err.Error() != "relay-keys line 1: not a 32-byte nonzero key in standard base64" {
		t.Errorf("bad relay key: %v", err)
	}
}

func TestParseExpires(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"1h": time.Hour, "8760h": 8760 * time.Hour, "1d": 24 * time.Hour, "365d": 365 * 24 * time.Hour, "never": 0, "7d": 7 * 24 * time.Hour,
	} {
		if got, err := ParseExpires(value); err != nil || got != want {
			t.Errorf("%s: %v %v", value, got, err)
		}
	}
	for _, value := range []string{"", "0h", "8761h", "0d", "366d", "1w", "h", "07d", "-1d", "1.5h", "Never"} {
		if _, err := ParseExpires(value); err == nil {
			t.Errorf("%q accepted", value)
		}
	}
}

func TestConfParsing(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	peer := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	text := "# comment\n\n[interface]  # section comment\nprivatekey=" + key + "\n  ADDRESS = 10.66.66.1/24,fd66:66::1/64\nFwMark = 0x1\nSaveConfig = false\n" +
		"[PEER]\n# Client = phone\nPublicKey = " + peer + " # inline\nENDPOINT = 192.0.2.1:51820\nPersistentKeepalive = 25\nallowedips = 10.66.66.2/32, fd66:66::2/128\n\n" +
		"[Peer]\nPublicKey = " + key + "\nAllowedIPs = 10.66.66.3/32\n"
	conf, err := parseConf([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if !conf.ipv6 || len(conf.peers) != 2 || conf.peers[0].name != "phone" || len(conf.peers[0].allowedIPs) != 2 {
		t.Fatalf("parsed %+v", conf)
	}
	stripped := string(stripConf([]byte(text)))
	for _, gone := range []string{"ADDRESS", "SaveConfig", "#", "phone"} {
		if strings.Contains(stripped, gone) {
			t.Errorf("stripped conf keeps %q:\n%s", gone, stripped)
		}
	}
	for _, kept := range []string{"FwMark = 0x1", "ENDPOINT = 192.0.2.1:51820", "PersistentKeepalive = 25", "PublicKey = " + peer + "\n"} {
		if !strings.Contains(stripped, kept) {
			t.Errorf("stripped conf lacks %q:\n%s", kept, stripped)
		}
	}
	// Removing a peer takes the blank line before it.
	if got := string(conf.withoutPeers(map[string]bool{key: true})); strings.Contains(got, "10.66.66.3") || strings.HasSuffix(got, "\n\n") {
		t.Fatalf("remove the last peer:\n%q", got)
	}
	if got := string(conf.withoutPeers(map[string]bool{peer: true})); strings.Contains(got, "phone") || !strings.Contains(got, "10.66.66.3") ||
		!strings.HasSuffix(got, "SaveConfig = false\n\n[Peer]\nPublicKey = "+key+"\nAllowedIPs = 10.66.66.3/32\n") {
		t.Fatalf("remove the first peer:\n%q", got)
	}

	for _, test := range []struct {
		text string
		line int
	}{
		{"[Interface]\nPrivateKey = " + key + "\nnonsense\n", 3},
		{"[Interface]\nPrivateKey = " + peer[:10] + "\n", 2},
		{"[Interface]\nPrivateKey = " + key + "\n[Peer]\nPublicKey = " + peer + "\nFrobnicate = 1\n", 5},
		{"[Interface]\nPrivateKey = " + key + "\n\n[Peer]\nAllowedIPs = 10.66.66.2/32\n", 3},
		{"[Interface]\nPrivateKey = " + key + "\n[Peer]\nPublicKey = " + peer + "\nAllowedIPs = 10.66.66.300/32\n", 5},
		{"[Peer]\nPublicKey = " + peer + "\n", 1},
		{"Address = 10.66.66.1/24\n", 1},
		{"[Interface]\nPrivateKey = " + key + "\n[Other]\n", 3},
	} {
		_, err := parseConf([]byte(test.text))
		want := fmt.Sprintf("wg-cuven.conf line %d: ", test.line)
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q: %v, want %s…", test.text, err, want)
		} else if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), peer[:10]) {
			t.Errorf("error %q holds a key", err)
		}
	}
}

func TestEnrollVector(t *testing.T) {
	f := newFixture(t)
	v := f.v
	var kid [8]byte
	hex.Decode(kid[:], []byte(v["kid"]))
	req := cuvenenroll.HelperRequest{
		KID: kid, X: v.bytes(t, "ekmProof"), DK: v.bytes(t, "devicePublicKey"), Model: v["model"], Proof: v["proof"],
	}
	resp, info := f.s.EnrollWithInfo(context.Background(), req)
	if !resp.OK || !resp.New || info.Code != "family" || info.Device != "family.1" || info.Used != 1 || info.Max != 5 {
		t.Fatalf("enroll: %+v %+v", resp, info)
	}
	// The sealed answer opens with the vector's seal key.
	r, err := cuvenenroll.Open(v.bytes(t, "sealKey"), kid, req.X, req.DK, resp.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "family.1" || fmt.Sprint(r.Addresses) != "[10.66.66.2/32 fd66:66::2/128]" {
		t.Fatalf("registration %s %v", r.Name, r.Addresses)
	}
	conf, clients, keys := f.read(relConf), f.read(relClients), f.read(relRelayKeys)
	psk := base64.StdEncoding.EncodeToString(r.PresharedKey)
	rk := base64.StdEncoding.EncodeToString(r.RelayKey)
	if !strings.HasSuffix(conf, "\n\n[Peer]\n# Client = family.1\nPublicKey = "+v["devicePublicKey"]+"\nPresharedKey = "+psk+
		"\nAllowedIPs = 10.66.66.2/32, fd66:66::2/128\n") {
		t.Fatalf("conf:\n%s", conf)
	}
	if !strings.HasSuffix(clients, "family.1\t"+v["devicePublicKey"]+"\t10.66.66.2\tfd66:66::2\t2026-12-01T18:40:00Z\tfamily\tiPhone\n") {
		t.Fatalf("clients:\n%s", clients)
	}
	if !strings.HasSuffix(keys, rk+" # family.1\n") || f.code("family").used != 1 {
		t.Fatalf("relay keys or used")
	}
	if _, ok := f.wg.peers[v["devicePublicKey"]]; !ok || string(f.wg.stripped) != string(stripConf([]byte(conf))) {
		t.Fatal("the interface does not have the new peer")
	}
	if _, err := os.Stat(filepath.Join(f.root, relTxnDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the transaction directory is left")
	}
	if _, err := os.Stat(filepath.Join(f.root, relWGTxnDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the WireGuard transaction directory is left")
	}
}

func TestEnrollStateTable(t *testing.T) {
	ctx := context.Background()
	t.Run("registered under this code, in any state", func(t *testing.T) {
		f := newFixture(t)
		d := newDevice(t)
		first := f.mustEnroll(d, "family", true)
		for _, change := range []func(){
			func() {}, // open
			func() { f.s.CodeClose(ctx, "family") },
			func() { f.now = f.now.Add(8 * 24 * time.Hour) },   // expired
			func() { f.s.CodeOpen(ctx, "family", 1, "never") }, // full
		} {
			change()
			before := f.snapshot()
			again := f.mustEnroll(d, "family", false)
			if again.Name != first.Name || !bytes.Equal(again.PresharedKey, first.PresharedKey) ||
				!bytes.Equal(again.RelayKey, first.RelayKey) || !slices.Equal(again.Addresses, first.Addresses) {
				t.Fatal("a re-enrollment gave other values")
			}
			f.sameFiles(before, "re-enrollment")
		}
		if f.code("family").used != 1 {
			t.Fatal("used changed")
		}
		// A peer missing from the interface is applied again.
		delete(f.wg.peers, base64.StdEncoding.EncodeToString(d.public))
		f.mustEnroll(d, "family", false)
		if _, ok := f.wg.peers[base64.StdEncoding.EncodeToString(d.public)]; !ok {
			t.Fatal("the peer was not re-applied")
		}
	})
	refused := func(t *testing.T, f *fixture, d device, codeName string, want cuvenenroll.ErrorCode) {
		t.Helper()
		before := f.snapshot()
		resp, _ := f.enroll(d, codeName)
		if resp.OK || resp.Error != want {
			t.Fatalf("got %+v, want %s", resp, want)
		}
		f.sameFiles(before, string(want))
	}
	t.Run("tombstoned", func(t *testing.T) {
		f := newFixture(t)
		d := newDevice(t)
		f.mustEnroll(d, "family", true)
		if _, err := f.s.DeviceRevoke(ctx, "family.1", false, false); err != nil {
			t.Fatal(err)
		}
		refused(t, f, d, "family", cuvenenroll.ErrDeviceRevoked)
	})
	t.Run("another code or a single-device client", func(t *testing.T) {
		f := newFixture(t)
		f.addCode("office", bytes.Repeat([]byte{0x42}, 32), 5, time.Time{})
		d := newDevice(t)
		f.mustEnroll(d, "family", true)
		refused(t, f, d, "office", cuvenenroll.ErrConflict)
		legacy := newDevice(t)
		public := base64.StdEncoding.EncodeToString(legacy.public)
		f.write(relClients, f.read(relClients)+"iphone\t"+public+"\t10.66.66.9\t-\t2026-11-30T10:00:00Z\n")
		refused(t, f, legacy, "family", cuvenenroll.ErrConflict)
	})
	t.Run("new, open", func(t *testing.T) {
		f := newFixture(t)
		r := f.mustEnroll(newDevice(t), "family", true)
		r2 := f.mustEnroll(newDevice(t), "family", true)
		if r.Name != "family.1" || r2.Name != "family.2" || f.code("family").used != 2 {
			t.Fatalf("names %s %s", r.Name, r2.Name)
		}
	})
	t.Run("new, full", func(t *testing.T) {
		f := newFixture(t)
		f.s.CodeOpen(ctx, "family", 1, "")
		f.mustEnroll(newDevice(t), "family", true)
		refused(t, f, newDevice(t), "family", cuvenenroll.ErrFull)
	})
	t.Run("new, expired", func(t *testing.T) {
		f := newFixture(t)
		f.now = f.now.Add(7 * 24 * time.Hour)
		refused(t, f, newDevice(t), "family", cuvenenroll.ErrExpired)
	})
	t.Run("new, closed or unknown", func(t *testing.T) {
		f := newFixture(t)
		f.s.CodeClose(ctx, "family")
		refused(t, f, newDevice(t), "family", cuvenenroll.ErrClosed)
		f.codes["gone"] = bytes.Repeat([]byte{0x55}, 32)
		refused(t, f, newDevice(t), "gone", cuvenenroll.ErrClosed)
	})
	t.Run("new, pool full", func(t *testing.T) {
		f := newFixture(t)
		var keys strings.Builder
		keys.WriteString(relayKeysHeader)
		for range MaxRelayKeys {
			keys.WriteString(base64.StdEncoding.EncodeToString(newDevice(t).private) + "\n")
		}
		f.write(relRelayKeys, keys.String())
		refused(t, f, newDevice(t), "family", cuvenenroll.ErrPoolFull)
	})
	t.Run("bad key, bad proof, interface down", func(t *testing.T) {
		f := newFixture(t)
		d := newDevice(t)
		req, _ := f.request(d, "family")
		before := f.snapshot()
		lowOrder := make([]byte, 32)
		lowOrder[0] = 1
		bad := req
		bad.DK = lowOrder
		if resp := f.s.Enroll(ctx, bad); resp.Error != cuvenenroll.ErrBadRequest {
			t.Fatalf("low-order key: %+v", resp)
		}
		bad = req
		bad.Model = "iPad"
		if resp := f.s.Enroll(ctx, bad); resp.Error != cuvenenroll.ErrBadProof {
			t.Fatalf("wrong proof: %+v", resp)
		}
		f.wg.up = false
		if resp := f.s.Enroll(ctx, req); resp.Error != cuvenenroll.ErrBusy {
			t.Fatalf("interface down: %+v", resp)
		}
		f.sameFiles(before, "refusals")
		f.write(relClients, clientsHeader+"broken\n")
		before = f.snapshot()
		f.wg.up = true
		if resp, info := f.s.EnrollWithInfo(ctx, req); resp.Error != cuvenenroll.ErrServerError || info.Err == nil ||
			info.Err.Error() != "clients line 2: must hold 5 to 7 tab-separated fields" {
			t.Fatalf("malformed file: %+v %v", resp, info.Err)
		}
		f.sameFiles(before, "malformed file")
	})
}

func TestAllocation(t *testing.T) {
	f := newFixture(t)
	f.write(relConf, strings.Replace(f.read(relConf), "fd66:66::1/64", "fd66:66::1/64", 1))
	f.legacyClient("legacy10", 10)
	for n := 2; n <= 15; n++ {
		if n != 10 {
			f.legacyClient(fmt.Sprintf("c%d", n), n)
		}
	}
	r := f.mustEnroll(newDevice(t), "family", true)
	if fmt.Sprint(r.Addresses) != "[10.66.66.16/32 fd66:66::16/128]" {
		t.Fatalf("addresses %v", r.Addresses)
	}

	// Revoked addresses are reused; a name a legacy client took is skipped.
	f = newFixture(t)
	f.legacyClient("family.1", 2)
	r = f.mustEnroll(newDevice(t), "family", true)
	if r.Name != "family.2" || r.Addresses[0].Addr() != netip.MustParseAddr("10.66.66.3") {
		t.Fatalf("got %s %v", r.Name, r.Addresses)
	}
	if _, err := f.s.DeviceRevoke(context.Background(), "family.2", true, false); err != nil {
		t.Fatal(err)
	}
	r = f.mustEnroll(newDevice(t), "family", true)
	if r.Addresses[0].Addr() != netip.MustParseAddr("10.66.66.3") || r.Name != "family.2" {
		t.Fatalf("after revoke: %s %v", r.Name, r.Addresses)
	}

	// An address only the running interface uses is not handed out.
	f = newFixture(t)
	f.wg.peers["x"] = []netip.Prefix{netip.MustParsePrefix("fd66:66::2/128")}
	r = f.mustEnroll(newDevice(t), "family", true)
	if r.Addresses[0].Addr() != netip.MustParseAddr("10.66.66.3") {
		t.Fatalf("running interface ignored: %v", r.Addresses)
	}
}

func TestPoolFullAt253(t *testing.T) {
	f := newFixture(t)
	f.s.CodeOpen(context.Background(), "family", MaxClients, "")
	var clients strings.Builder
	clients.WriteString(clientsHeader)
	for n := 2; n <= 254; n++ {
		fmt.Fprintf(&clients, "c%d\t%s\t10.66.66.%d\t-\tx\n", n, base64.StdEncoding.EncodeToString(newDevice(t).public), n)
	}
	f.write(relClients, clients.String())
	before := f.snapshot()
	if resp, _ := f.enroll(newDevice(t), "family"); resp.Error != cuvenenroll.ErrPoolFull {
		t.Fatalf("got %+v", resp)
	}
	f.sameFiles(before, "pool full")
}

func TestEnrollFaults(t *testing.T) {
	for _, step := range []string{"write wg-cuven.conf", "write relay-keys", "write clients", "write codes", "apply", "commit"} {
		t.Run(step, func(t *testing.T) {
			f := newFixture(t)
			f.mustEnroll(newDevice(t), "family", true)
			before := f.snapshot()
			wgBefore := string(f.wg.stripped)
			f.s.fault = func(name string) error {
				if name == step {
					return errors.New("injected")
				}
				return nil
			}
			if resp, _ := f.enroll(newDevice(t), "family"); resp.Error != cuvenenroll.ErrServerError {
				t.Fatalf("got %+v", resp)
			}
			f.sameFiles(before, step)
			if string(f.wg.stripped) != string(stripConf([]byte(f.read(relConf)))) || string(f.wg.stripped) != wgBefore {
				t.Fatal("the interface does not match the restored configuration")
			}
		})
	}
	t.Run("syncconf fails", func(t *testing.T) {
		f := newFixture(t)
		before := f.snapshot()
		f.wg.failSync = true
		if resp, _ := f.enroll(newDevice(t), "family"); resp.Error != cuvenenroll.ErrServerError {
			t.Fatalf("got %+v", resp)
		}
		// The rollback's syncconf failed too, so the manifest stays for the
		// next recovery.
		f.wg.failSync = false
		if recovered, err := f.s.Recover(context.Background()); err != nil || !recovered {
			t.Fatalf("recover: %v %v", recovered, err)
		}
		f.sameFiles(before, "syncconf failure")
	})
}

func TestRecover(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	before := f.snapshot()
	// A crash after the manifest was written and two targets changed.
	tx, err := f.s.begin(ctx, relConf, relRelayKeys, relClients, relCodes)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.write(relCodes, []byte(codesHeader)); err != nil {
		t.Fatal(err)
	}
	if err := tx.write(relConf, []byte("[Interface]\nPrivateKey = "+f.v["serverPrivateKey"]+"\n[Peer]\nPublicKey = "+f.v["devicePublicKey"]+"\n")); err != nil {
		t.Fatal(err)
	}
	if recovered, err := f.s.Recover(ctx); err != nil || !recovered {
		t.Fatalf("recover: %v %v", recovered, err)
	}
	f.sameFiles(before, "recovery")
	if string(f.wg.stripped) != string(stripConf([]byte(f.read(relConf)))) {
		t.Fatal("the interface was not restored")
	}

	// A crash before the manifest: the backups go, the targets stay.
	for _, dir := range []string{relTxnDir, relWGTxnDir} {
		os.Mkdir(filepath.Join(f.root, dir), 0o700)
		f.write(dir+"/codes", "stale backup")
	}
	f.write(relCodes, f.read(relCodes)) // unchanged
	if recovered, err := f.s.Recover(ctx); err != nil || recovered {
		t.Fatalf("recover without a manifest: %v %v", recovered, err)
	}
	f.sameFiles(before, "recovery without a manifest")

	// A target that did not exist is removed again.
	os.Remove(filepath.Join(f.root, relRevoked))
	before = f.snapshot()
	tx, err = f.s.begin(ctx, relRevoked)
	if err != nil {
		t.Fatal(err)
	}
	tx.write(relRevoked, []byte(revokedHeader))
	if recovered, err := f.s.Recover(ctx); err != nil || !recovered {
		t.Fatal(err)
	}
	f.sameFiles(before, "recovery of a new file")

	// A manifest that names another file is refused.
	os.Mkdir(filepath.Join(f.root, relTxnDir), 0o700)
	f.write(relManifest, manifestHeader+"\n1\t0600\t0\t0\tetc/shadow\tetc/cuven/.txn/shadow\n")
	if _, err := f.s.Recover(ctx); err == nil {
		t.Fatal("a manifest naming another file was accepted")
	}
}

func TestConcurrentEnroll(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CodeOpen(context.Background(), "family", 10, ""); err != nil {
		t.Fatal(err)
	}
	type result struct {
		resp cuvenenroll.HelperResponse
		r    cuvenenroll.Registration
	}
	results := make([]result, 20)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			d := newDevice(t)
			req, sealKey := f.request(d, "family")
			// Each request takes the lock, as the helper does.
			s := Open(Paths{Root: f.root}, f.wg, func() time.Time { return testNow })
			unlock, err := s.Lock(context.Background(), 30*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			resp := s.Enroll(context.Background(), req)
			unlock()
			results[i].resp = resp
			if resp.OK {
				results[i].r, err = cuvenenroll.Open(sealKey, req.KID, req.X, req.DK, resp.Sealed)
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	created, full := 0, 0
	names, addresses := map[string]bool{}, map[netip.Prefix]bool{}
	for _, result := range results {
		switch {
		case result.resp.OK && result.resp.New:
			created++
			names[result.r.Name] = true
			for _, a := range result.r.Addresses {
				addresses[a] = true
			}
		case result.resp.Error == cuvenenroll.ErrFull:
			full++
		default:
			t.Errorf("unexpected answer %+v", result.resp)
		}
	}
	if created != 10 || full != 10 || len(names) != 10 || len(addresses) != 20 || f.code("family").used != 10 {
		t.Fatalf("created %d, full %d, names %d, addresses %d, used %d", created, full, len(names), len(addresses), f.code("family").used)
	}
}

func TestLockFD(t *testing.T) {
	f := newFixture(t)
	unlock, err := f.s.Lock(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Lock(context.Background(), 100*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	unlock()
	lock, err := os.Open(f.s.paths.Lock())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := f.s.CheckLockFD(int(lock.Fd())); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(filepath.Join(f.root, relCodes))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := f.s.CheckLockFD(int(other.Fd())); err == nil {
		t.Fatal("another file was accepted as the lock")
	}
}
