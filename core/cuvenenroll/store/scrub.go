package store

import (
	"context"
	"errors"
	"time"
)

// DESIGN19 PRIV-2, relay amnesia (an operator option, off by default; the relay's -peer-scrub): kernel WireGuard
// keeps, per peer, the time of its latest handshake and its transfer counters until the interface goes down. The
// scrub removes every peer that cannot have a live session and adds it back from the configuration, which zeroes
// both. A peer whose latest handshake is older than scrubAfter has no live Cuven session: the client keeps the
// session alive with a keepalive every 25 s (or the obfuscation's own), so WireGuard usually handshakes about every
// 2 minutes (as responder, wireguard-go rekeys after 165–180 s; about 205 s plus an RTT when a keepalive is lost),
// and the client reconnects past 200 s without one (wg/tunnel.go staleAfter), so a live session's handshake age at
// the relay stays at most about 235 s, below the 5-minute scrubAfter. A plain WireGuard client without
// keepalives can be scrubbed while idle: the relay then cannot reach it until it sends again (its next packet
// costs one ordinary handshake).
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
// many peers it scrubbed. It converges: a configured peer missing from the interface (a scrub whose sync failed,
// or a helper that died between the removal and the sync) is put back by syncing, whether or not anything is
// stale now. The caller holds the lock.
func (s *Store) PeerScrub(ctx context.Context) (int, error) {
	remover, ok := s.wg.(PeerRemover)
	if !ok {
		return 0, errUnsupportedScrub
	}
	if up, err := s.wg.Up(ctx); err != nil || !up {
		return 0, err // No interface: nothing is kept.
	}
	// As every transaction does: an interrupted change is finished first, so no uncommitted configuration
	// reaches the kernel.
	if _, err := s.Recover(ctx); err != nil {
		return 0, err
	}
	// Rotation times past the stale window are residue too (connection times, per hashed key). Best effort: a
	// full or failing /run must not keep the healing sync below from running; its error is returned at the end.
	pruneErr := s.prunePQEvents()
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
	missing := false
	for _, peer := range conf.peers {
		last, present := handshakes[peer.publicKey]
		if !present {
			missing = true
			continue
		}
		if last.IsZero() || now.Sub(last) <= scrubAfter || s.pqRecent(events, peer.publicKey, pqEventRotate, pqStaleAfter) > 0 {
			continue
		}
		stale = append(stale, peer.publicKey)
	}
	if len(stale) == 0 && !missing {
		return 0, pruneErr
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
	return removed, pruneErr
}

var errUnsupportedScrub = errors.New("this WireGuard cannot remove peers")
