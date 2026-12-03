package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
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
	kind := pqEventKind(req.Op)
	if kind == "" {
		return nil, PQRefusedFormat
	}
	// A rate-refused request changes nothing: it runs no wg and no stale sweep.
	if !s.allowPQ(device, kind) {
		return nil, PQRefusedRate
	}
	defer s.revertStale(ctx, setter, conf, device)
	if req.Op == pqpsk.OpRevert {
		if setter.SetPresharedKey(ctx, device, static) != nil {
			return nil, PQRefusedUnavailable
		}
		return nil, ""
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

// pqEventKind is the event log kind of an operation, or "" for an unknown one.
func pqEventKind(op byte) string {
	switch op {
	case pqpsk.OpRevert:
		return pqEventRevert
	case pqpsk.OpRotate:
		return pqEventRotate
	}
	return ""
}

// PQPrecheck checks a request's proof and its peer's rate without the lock and without writing anything, so
// requests that fail either never hold the helper's lock or run wg. Store.PQ checks both again under the lock. It
// returns a refusal code or "".
func (s *Store) PQPrecheck(req pqpsk.Request, ekm []byte) string {
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return PQRefusedUnavailable
	}
	defer clear(data)
	conf, err := parseConf(data)
	if err != nil {
		return PQRefusedUnavailable
	}
	if conf.peerByKey(base64.StdEncoding.EncodeToString(req.Device[:])) == nil {
		return PQRefusedUnknown
	}
	dh, err := pqpsk.DH(conf.privateKey, req.Device[:])
	if err != nil {
		return PQRefusedProof
	}
	defer clear(dh)
	if !req.Verify(dh, ekm) {
		return PQRefusedProof
	}
	kind := pqEventKind(req.Op)
	if kind == "" {
		return PQRefusedFormat
	}
	if s.pqRecent(s.pqEvents(), base64.StdEncoding.EncodeToString(req.Device[:]), kind, pqRotateInterval) >= pqRotateBurst {
		return PQRefusedRate
	}
	return ""
}

// PQRevertAll restores the configured pre-shared key of every peer whose kernel key differs from it. The caller
// holds the lock. It returns the number of peers restored, or a refusal code.
func (s *Store) PQRevertAll(ctx context.Context) (int, string) {
	setter, ok := s.wg.(PSKSetter)
	if !ok {
		return 0, PQRefusedUnavailable
	}
	if up, err := s.wg.Up(ctx); err != nil || !up {
		return 0, "" // No interface: nothing is rotated.
	}
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return 0, PQRefusedUnavailable
	}
	defer clear(data)
	conf, err := parseConf(data)
	if err != nil {
		return 0, PQRefusedUnavailable
	}
	current, err := setter.PresharedKeys(ctx)
	if err != nil {
		return 0, PQRefusedUnavailable
	}
	restored := 0
	for _, peer := range conf.peers {
		static, err := staticPSK(peer)
		key, present := current[peer.publicKey]
		if err == nil && present && !pskEqual(key, static) && setter.SetPresharedKey(ctx, peer.publicKey, static) == nil {
			restored++
		}
		clear(static)
		clear(key)
	}
	return restored, ""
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
	events := s.pqEvents()
	for _, peer := range conf.peers {
		// A key rotated within pqStaleAfter is fresh even without a handshake yet: its device may still be
		// connecting (after a server reboot no peer has one).
		if peer.publicKey == skip || s.pqRecent(events, peer.publicKey, pqEventRotate, pqStaleAfter) > 0 {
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

// The tmpfs event log: one "id kind unix-time" line per rotation (r) or revert (v), where id is a truncated hash
// of the peer's public key. Entries older than pqStaleAfter are ignored when read and dropped when the log is next
// written. It bounds each peer's rotations and reverts, and tells revertStale which keys are fresh. It lasts until
// reboot only and names no key.
const (
	pqEventRotate = "r"
	pqEventRevert = "v"
)

type pqEvent struct {
	id, kind string
	at       time.Time
}

func pqPeerID(peer string) string {
	sum := sha256.Sum256([]byte("pq-rate " + peer))
	return hex.EncodeToString(sum[:8])
}

// pqEvents reads the log, dropping entries older than pqStaleAfter.
func (s *Store) pqEvents() []pqEvent {
	data, err := os.ReadFile(s.paths.path(relPQRate))
	if err != nil {
		return nil
	}
	now := s.now()
	var events []pqEvent
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 {
			continue
		}
		unix, err := strconv.ParseInt(fields[2], 10, 64)
		if at := time.Unix(unix, 0); err == nil && now.Sub(at) < pqStaleAfter {
			events = append(events, pqEvent{id: fields[0], kind: fields[1], at: at})
		}
	}
	return events
}

// pqRecent counts peer's events of kind within d.
func (s *Store) pqRecent(events []pqEvent, peer, kind string, d time.Duration) int {
	id, now, n := pqPeerID(peer), s.now(), 0
	for _, e := range events {
		if e.id == id && e.kind == kind && now.Sub(e.at) < d {
			n++
		}
	}
	return n
}

// allowPQ records an event of kind for peer unless pqRotateBurst of that kind happened within pqRotateInterval.
// Without the log there is no limit, so a failed write refuses.
func (s *Store) allowPQ(peer, kind string) bool {
	events := s.pqEvents()
	if s.pqRecent(events, peer, kind, pqRotateInterval) >= pqRotateBurst {
		return false
	}
	events = append(events, pqEvent{id: pqPeerID(peer), kind: kind, at: s.now()})
	return s.writePQEvents(events) == nil
}

// writePQEvents replaces the log with events; with none it removes the log.
func (s *Store) writePQEvents(events []pqEvent) error {
	path := s.paths.path(relPQRate)
	if len(events) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e.id + " " + e.kind + " " + strconv.FormatInt(e.at.Unix(), 10) + "\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A temporary file and a rename, so a full /run never leaves a truncated log (which would lift the limits).
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rotations-*")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// prunePQEvents drops the log's entries older than pqStaleAfter now, and the log itself when none is left
// (PRIV-2: the times of rotations no longer needed for limits or the stale sweep are not kept).
func (s *Store) prunePQEvents() error {
	if _, err := os.Stat(s.paths.path(relPQRate)); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return s.writePQEvents(s.pqEvents())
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
	for _, peer := range conf.peers {
		key, present := before[peer.publicKey]
		static, err := staticPSK(peer)
		if err != nil || !present || pskEqual(key, static) {
			clear(static)
			continue
		}
		clear(static)
		// A key that cannot be kept fails nothing else: its device recovers by rotating again.
		_ = setter.SetPresharedKey(ctx, peer.publicKey, key)
	}
	return nil
}
