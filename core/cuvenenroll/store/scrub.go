package store

import (
	"context"
	"errors"
	"time"
)

// DESIGN19 PRIV-2, relay amnesia (an operator option, off by default; the relay's -peer-scrub): kernel WireGuard
// keeps, per peer, the time of its latest handshake and its transfer counters until the interface goes down. The
// scrub removes every peer that cannot have a live session and adds it back from the configuration, which zeroes
// both. A peer whose latest handshake is older than scrubAfter has no live session (WireGuard rekeys every two
// minutes while traffic flows and rejects a session key after three), so the scrub never ends a tunnel in use.
// A peer with a rotation within pqStaleAfter is left alone, as revertStale leaves it: its device may still be
// starting its first handshake. The scrub runs in the root helper under its lock, so it never overlaps a rotation,
// a revert or an enrollment sync. Re-adding a peer gives it its configured pre-shared key, which for a scrubbed peer
// is what revertStale would restore anyway.

// scrubAfter is how long a peer's latest handshake must lie in the past before the scrub clears it.
const scrubAfter = 5 * time.Minute

// PeerRemover is the part of WireGuard the scrub needs beyond WireGuard.
type PeerRemover interface {
	RemovePeer(ctx context.Context, peer string) error
}

// PeerScrub clears the handshake time and transfer counters of every peer without a live session. It returns how
// many peers it scrubbed. The caller holds the lock.
func (s *Store) PeerScrub(ctx context.Context) (int, error) {
	remover, ok := s.wg.(PeerRemover)
	if !ok {
		return 0, errUnsupportedScrub
	}
	if up, err := s.wg.Up(ctx); err != nil || !up {
		return 0, err // No interface: nothing is kept.
	}
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return 0, err
	}
	defer clear(data)
	conf, err := parseConf(data)
	if err != nil {
		return 0, err
	}
	handshakes, err := s.wg.LatestHandshakes(ctx)
	if err != nil {
		return 0, err
	}
	events, now := s.pqEvents(), s.now()
	var stale []string
	for _, peer := range conf.peers {
		last := handshakes[peer.publicKey]
		if last.IsZero() || now.Sub(last) <= scrubAfter || s.pqRecent(events, peer.publicKey, pqEventRotate, pqStaleAfter) > 0 {
			continue
		}
		stale = append(stale, peer.publicKey)
	}
	if len(stale) == 0 {
		return 0, nil
	}
	removed := 0
	for _, peer := range stale {
		if remover.RemovePeer(ctx, peer) == nil {
			removed++
		}
	}
	// The sync adds the removed peers back from the configuration; keepRotated keeps every other peer's key.
	if err := s.syncConf(ctx); err != nil {
		return removed, err
	}
	return removed, nil
}

var errUnsupportedScrub = errors.New("this WireGuard cannot remove peers")
