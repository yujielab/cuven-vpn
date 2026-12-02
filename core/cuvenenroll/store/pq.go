package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN15 I12b on the server (WP-PQ, 实验性): the root helper's half of the post-quantum pre-shared key rotation
// (package pqpsk). Rotated keys live only in the kernel: nothing is written but a tmpfs rate-limit file under
// /run, which holds a hash of the peer's public key and a time.

// PSKSetter is the part of WireGuard that rotation needs. The exec implementation passes keys through pipes.
type PSKSetter interface {
	// PresharedKeys returns every peer's current pre-shared key by public key; nil means none.
	PresharedKeys(ctx context.Context) (map[string][]byte, error)
	// SetPresharedKey sets one peer's pre-shared key; nil removes it.
	SetPresharedKey(ctx context.Context, peer string, psk []byte) error
}

// The PQ refusal codes the helper answers with.
const (
	PQRefusedFormat      = "format"
	PQRefusedUnknown     = "unknown"
	PQRefusedProof       = "proof"
	PQRefusedRate        = "rate"
	PQRefusedUnavailable = "unavailable"
)

const (
	// relPQRate is in the helper's RuntimeDirectory (tmpfs, kept between helper instances, gone at reboot).
	relPQRate = "run/cuven-pq/rotations"
	// pqRotateInterval and pqRotateBurst bound one peer's rotations: at most pqRotateBurst within
	// pqRotateInterval. A burst above one lets a client whose answer was lost (the kernel already has a key the
	// client never saw) rotate again at once, so it recovers within seconds (TestStorePQChaos).
	pqRotateInterval = time.Minute
	pqRotateBurst    = 3
	// pqStaleAfter is how long a peer on a rotated key may go without a handshake before the helper restores
	// its static key: a client that lost PSK' then reconnects with the static key.
	pqStaleAfter = 5 * time.Minute
)

// PQ serves one rotation or revert request whose connection exporter is ekm. It returns the ciphertext of a
// rotation (nil for a revert) or a refusal code. The caller holds the lock.
func (s *Store) PQ(ctx context.Context, req pqpsk.Request, ekm []byte) (ct []byte, refused string) {
	setter, ok := s.wg.(PSKSetter)
	if !ok {
		return nil, PQRefusedUnavailable
	}
	if up, err := s.wg.Up(ctx); err != nil || !up {
		return nil, PQRefusedUnavailable
	}
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return nil, PQRefusedUnavailable
	}
	defer clear(data)
	conf, err := parseConf(data)
	if err != nil {
		return nil, PQRefusedUnavailable
	}
	device := base64.StdEncoding.EncodeToString(req.Device[:])
	peer := conf.peerByKey(device)
	if peer == nil {
		return nil, PQRefusedUnknown
	}
	dh, err := pqpsk.DH(conf.privateKey, req.Device[:])
	if err != nil {
		return nil, PQRefusedProof
	}
	defer clear(dh)
	if !req.Verify(dh, ekm) {
		return nil, PQRefusedProof
	}
	static, err := staticPSK(peer)
	if err != nil {
		return nil, PQRefusedUnavailable
	}
	defer clear(static)
	defer s.revertStale(ctx, setter, conf, device)
	switch req.Op {
	case pqpsk.OpRevert:
		if setter.SetPresharedKey(ctx, device, static) != nil {
			return nil, PQRefusedUnavailable
		}
		return nil, ""
	case pqpsk.OpRotate:
		if !s.allowRotation(device) {
			return nil, PQRefusedRate
		}
		ct, psk, err := pqpsk.Encapsulate(req, static, dh)
		if err != nil {
			return nil, PQRefusedFormat
		}
		defer clear(psk)
		if setter.SetPresharedKey(ctx, device, psk) != nil {
			return nil, PQRefusedUnavailable
		}
		return ct, ""
	}
	return nil, PQRefusedFormat
}

// staticPSK decodes a peer's configured pre-shared key; nil when it has none.
func staticPSK(peer *confPeer) ([]byte, error) {
	if peer.presharedKey == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(peer.presharedKey)
}

// revertStale restores the static key of every peer that runs on a rotated key but has had no handshake for
// pqStaleAfter, except skip (the peer just served). Failures are ignored: the next request retries.
func (s *Store) revertStale(ctx context.Context, setter PSKSetter, conf *wgConf, skip string) {
	current, err := setter.PresharedKeys(ctx)
	if err != nil {
		return
	}
	defer func() {
		for _, key := range current {
			clear(key)
		}
	}()
	handshakes, err := s.wg.LatestHandshakes(ctx)
	if err != nil {
		return
	}
	now := s.now()
	for _, peer := range conf.peers {
		if peer.publicKey == skip {
			continue
		}
		static, err := staticPSK(peer)
		if err != nil {
			continue
		}
		key, present := current[peer.publicKey]
		if !present || pskEqual(key, static) {
			clear(static)
			continue
		}
		if last := handshakes[peer.publicKey]; last.IsZero() || now.Sub(last) > pqStaleAfter {
			_ = setter.SetPresharedKey(ctx, peer.publicKey, static)
		}
		clear(static)
	}
}

// pskEqual treats nil and all-zero keys as the same "none".
func pskEqual(a, b []byte) bool {
	zero := make([]byte, pqpsk.KeySize)
	if a == nil {
		a = zero
	}
	if b == nil {
		b = zero
	}
	return pqpsk.Equal(a, b)
}

// allowRotation records a rotation of peer unless pqRotateBurst happened within pqRotateInterval. The record is a tmpfs
// file of "hash time" lines, so it lasts until reboot only and names no key.
func (s *Store) allowRotation(peer string) bool {
	sum := sha256.Sum256([]byte("pq-rate " + peer))
	id := hex.EncodeToString(sum[:8])
	now := s.now()
	path := s.paths.path(relPQRate)
	var kept []string
	recent := 0
	if data, err := os.ReadFile(path); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) != 2 {
				continue
			}
			at, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || now.Sub(time.Unix(at, 0)) >= pqRotateInterval {
				continue
			}
			if fields[0] == id {
				recent++
			}
			kept = append(kept, scanner.Text())
		}
	}
	if recent >= pqRotateBurst {
		return false
	}
	kept = append(kept, id+" "+strconv.FormatInt(now.Unix(), 10))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		// Without the record there is no limit; refuse rather than allow unbounded rotations.
		return false
	}
	return true
}

// keepRotated runs sync with the kernel's rotated keys kept: wg syncconf sets every peer's configured static key,
// so the keys that differed before are set again after.
func (s *Store) keepRotated(ctx context.Context, sync func() error) error {
	setter, ok := s.wg.(PSKSetter)
	if !ok {
		return sync()
	}
	before, err := setter.PresharedKeys(ctx)
	if err != nil {
		return sync()
	}
	defer func() {
		for _, key := range before {
			clear(key)
		}
	}()
	if err := sync(); err != nil {
		return err
	}
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return nil
	}
	defer clear(data)
	conf, err := parseConf(data)
	if err != nil {
		return nil
	}
	var failed error
	for _, peer := range conf.peers {
		key, present := before[peer.publicKey]
		static, err := staticPSK(peer)
		if err != nil || !present || pskEqual(key, static) {
			clear(static)
			continue
		}
		clear(static)
		if err := setter.SetPresharedKey(ctx, peer.publicKey, key); err != nil {
			failed = errors.New("could not keep a rotated pre-shared key")
		}
	}
	return failed
}
