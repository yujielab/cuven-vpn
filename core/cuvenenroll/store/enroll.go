package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"

	"golang.org/x/crypto/curve25519"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// hostAddress4 and hostAddress6 are the tunnel addresses of host n (§9.4).
// The IPv6 address is fd66:66:: followed by n in decimal digits, exactly as
// cuvenctl writes it.
func hostAddress4(n int) netip.Addr { return netip.AddrFrom4([4]byte{10, 66, 66, byte(n)}) }

func hostAddress6(n int) netip.Addr { return netip.MustParseAddr("fd66:66::" + strconv.Itoa(n)) }

// usedAddresses collects, by parsed value, every address that the clients,
// the configuration (peers and interface) and the running interface use.
func (st *state) usedAddresses(running []netip.Prefix) map[netip.Addr]bool {
	used := map[netip.Addr]bool{}
	for _, c := range st.clients.rows {
		used[c.ipv4] = true
		if c.ipv6.IsValid() {
			used[c.ipv6] = true
		}
	}
	for _, prefix := range st.conf.addresses {
		used[prefix.Addr()] = true
	}
	for _, p := range st.conf.peers {
		for _, prefix := range p.allowedIPs {
			used[prefix.Addr()] = true
		}
	}
	for _, prefix := range running {
		used[prefix.Addr()] = true
	}
	return used
}

// freeHost returns the lowest n from 2 to 254 for which neither address is used.
func freeHost(used map[netip.Addr]bool) (int, bool) {
	for n := 2; n <= 254; n++ {
		if !used[hostAddress4(n)] && !used[hostAddress6(n)] {
			return n, true
		}
	}
	return 0, false
}

// deviceName returns "<code>.<k>" with k the lowest integer from first on
// that no client name takes.
func (st *state) deviceName(codeName string, first int) string {
	for k := first; ; k++ {
		name := codeName + "." + strconv.Itoa(k)
		if st.clients.byName(name) == nil {
			return name
		}
	}
}

// serverPublicKey derives the server's WireGuard public key from the
// configuration's private key.
func (st *state) serverPublicKey() ([]byte, error) {
	return curve25519.X25519(st.conf.privateKey, curve25519.Basepoint)
}

// EnrollInfo describes the outcome of an enrollment for the journal. It holds
// names and counts only.
type EnrollInfo struct {
	Code   string // "" when no code matched
	Device string
	Used   int
	Max    int
	// Err explains a server_error or busy for the journal; it holds no value.
	Err error
}

// Enroll registers a device (§9.5). The caller holds the lock.
func (s *Store) Enroll(ctx context.Context, req cuvenenroll.HelperRequest) cuvenenroll.HelperResponse {
	resp, _ := s.EnrollWithInfo(ctx, req)
	return resp
}

func refuse(code cuvenenroll.ErrorCode) cuvenenroll.HelperResponse {
	return cuvenenroll.HelperResponse{Error: code}
}

// EnrollWithInfo is Enroll that also describes the outcome for the journal.
func (s *Store) EnrollWithInfo(ctx context.Context, req cuvenenroll.HelperRequest) (cuvenenroll.HelperResponse, EnrollInfo) {
	var info EnrollInfo
	fail := func(code cuvenenroll.ErrorCode, err error) (cuvenenroll.HelperResponse, EnrollInfo) {
		info.Err = err
		return refuse(code), info
	}
	if _, err := s.Recover(ctx); err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}
	st, err := s.load()
	if err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}

	// The code, then the key and the proof, before any state is revealed.
	var c *code
	var keys cuvenenroll.CodeKeys
	for _, candidate := range st.codes {
		derived, err := cuvenenroll.DeriveCode(candidate.secret)
		if err == nil && derived.KID == req.KID {
			c, keys = candidate, derived
			break
		}
		clearKeys(derived)
	}
	if c == nil {
		return fail(cuvenenroll.ErrClosed, nil)
	}
	defer clearKeys(keys)
	info.Code, info.Used, info.Max = c.name, c.used, c.max
	dh, err := cuvenenroll.DH(st.conf.privateKey, req.DK)
	if err != nil {
		return fail(cuvenenroll.ErrBadRequest, nil)
	}
	proofKey, sealKey, err := cuvenenroll.SessionKeys(dh, keys.EnrollKey)
	clear(dh)
	if err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}
	defer clear(proofKey)
	defer clear(sealKey)
	if !cuvenenroll.VerifyProof(proofKey, req.KID, req.X, req.DK, req.Model, req.Proof) {
		return fail(cuvenenroll.ErrBadProof, nil)
	}
	seal := func(r cuvenenroll.Registration) (string, error) {
		return cuvenenroll.Seal(sealKey, req.KID, req.X, req.DK, r, s.rand)
	}

	publicKey := base64.StdEncoding.EncodeToString(req.DK)
	for _, t := range st.revoked {
		if t.publicKey == publicKey && t.code == c.name {
			return fail(cuvenenroll.ErrDeviceRevoked, nil)
		}
	}
	if existing := st.clients.byKey(publicKey); existing != nil {
		if existing.code != c.name {
			return fail(cuvenenroll.ErrConflict, nil)
		}
		info.Device = existing.name
		return s.reenroll(ctx, st, existing, seal, info)
	}
	if st.conf.peerByKey(publicKey) != nil {
		return fail(cuvenenroll.ErrConflict, nil)
	}
	if server, err := st.serverPublicKey(); err != nil || bytes.Equal(server, req.DK) {
		return fail(cuvenenroll.ErrConflict, nil)
	}

	now := s.now()
	switch c.state(now) {
	case "closed":
		return fail(cuvenenroll.ErrClosed, nil)
	case "expired":
		return fail(cuvenenroll.ErrExpired, nil)
	case "full":
		return fail(cuvenenroll.ErrFull, nil)
	}
	if up, err := s.wg.Up(ctx); err != nil || !up {
		if err == nil {
			err = errors.New("the WireGuard interface wg-cuven is not up")
		}
		return fail(cuvenenroll.ErrBusy, err)
	}
	running, err := s.wg.AllowedIPs(ctx)
	if err != nil {
		return fail(cuvenenroll.ErrBusy, err)
	}
	n, ok := freeHost(st.usedAddresses(running))
	if !ok || len(st.relayKeys.entries) >= MaxRelayKeys {
		return fail(cuvenenroll.ErrPoolFull, nil)
	}

	presharedKey, err := s.randomKey(nil)
	if err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}
	defer clear(presharedKey)
	relayKey, err := s.randomKey(func(key []byte) bool { return st.relayKeys.contains(key) || st.enrollKeys.contains(key) })
	if err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}
	defer clear(relayKey)
	device := &client{
		name: st.deviceName(c.name, c.used+1), publicKey: publicKey, ipv4: hostAddress4(n),
		added: now.UTC().Format(timeLayout), code: c.name, model: req.Model,
	}
	if device.model == "" {
		device.model = "-"
	}
	allowed := []netip.Prefix{netip.PrefixFrom(device.ipv4, 32)}
	if st.conf.ipv6 {
		device.ipv6 = hostAddress6(n)
		allowed = append(allowed, netip.PrefixFrom(device.ipv6, 128))
	}
	info.Device = device.name
	sealed, err := seal(cuvenenroll.Registration{
		Name: device.name, Addresses: allowed, PresharedKey: presharedKey, RelayKey: relayKey,
	})
	if err != nil {
		return fail(cuvenenroll.ErrServerError, errors.New("the registration could not be sealed"))
	}

	c.used++
	files := map[string][]byte{
		relConf:      st.conf.withPeer(device.name, publicKey, presharedKey, allowed),
		relRelayKeys: st.relayKeys.format(nil, keyEntry{key: relayKey, name: device.name}),
		relClients:   st.clients.format(nil, device),
		relCodes:     formatCodes(st.codes),
	}
	err = s.change(ctx, files)
	clear(files[relConf])
	clear(files[relRelayKeys])
	if err != nil {
		return fail(cuvenenroll.ErrServerError, err)
	}
	info.Used = c.used
	return cuvenenroll.HelperResponse{OK: true, New: true, Sealed: sealed}, info
}

// reenroll answers a device that is already registered under its code with
// its stored registration, and re-applies its peer if the interface lacks it.
func (s *Store) reenroll(ctx context.Context, st *state, device *client, seal func(cuvenenroll.Registration) (string, error),
	info EnrollInfo) (cuvenenroll.HelperResponse, EnrollInfo) {
	peer := st.conf.peerByKey(device.publicKey)
	relayKey := st.relayKeys.byName(device.name)
	if peer == nil || peer.presharedKey == "" || relayKey == nil {
		info.Err = fmt.Errorf("the configuration lacks the peer, preshared key or relay key of device %s", device.name)
		return refuse(cuvenenroll.ErrServerError), info
	}
	presharedKey, _ := decodeKey(peer.presharedKey)
	defer clear(presharedKey)
	addresses := []netip.Prefix{netip.PrefixFrom(device.ipv4, 32)}
	if device.ipv6.IsValid() {
		addresses = append(addresses, netip.PrefixFrom(device.ipv6, 128))
	}
	sealed, err := seal(cuvenenroll.Registration{
		Name: device.name, Addresses: addresses, PresharedKey: presharedKey, RelayKey: relayKey,
	})
	if err != nil {
		info.Err = errors.New("the registration could not be sealed")
		return refuse(cuvenenroll.ErrServerError), info
	}
	up, err := s.wg.Up(ctx)
	if err != nil {
		info.Err = err
		return refuse(cuvenenroll.ErrBusy), info
	}
	if up {
		handshakes, err := s.wg.LatestHandshakes(ctx)
		if _, present := handshakes[device.publicKey]; err != nil || !present {
			if err := s.syncConf(ctx); err != nil {
				info.Err = err
				return refuse(cuvenenroll.ErrBusy), info
			}
		}
	}
	return cuvenenroll.HelperResponse{OK: true, New: false, Sealed: sealed}, info
}

// randomKey returns 32 random nonzero bytes that taken does not refuse.
func (s *Store) randomKey(taken func([]byte) bool) ([]byte, error) {
	for range 8 {
		key := make([]byte, 32)
		if _, err := io.ReadFull(s.rand, key); err != nil {
			return nil, err
		}
		if !bytes.Equal(key, make([]byte, 32)) && (taken == nil || !taken(key)) {
			return key, nil
		}
	}
	return nil, errors.New("no usable random key")
}

func clearKeys(keys cuvenenroll.CodeKeys) {
	clear(keys.RelayKey)
	clear(keys.EnrollKey)
}
