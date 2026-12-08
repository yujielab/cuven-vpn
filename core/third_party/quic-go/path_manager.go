package quic

import (
	"crypto/rand"
	"net"
	"slices"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

type pathID int64

const invalidPathID pathID = -1

// Maximum number of paths to keep track of.
// If the peer probes another path (before the pathTimeout of an existing path expires),
// this probing attempt is ignored.
const maxPaths = 3

// If no packet is received for a path for pathTimeout,
// the path can be evicted when the peer probes another path.
// This prevents an attacker from churning through paths by duplicating packets and
// sending them with spoofed source addresses.
const pathTimeout = 5 * time.Second

type path struct {
	id             pathID
	addr           net.Addr
	lastPacketTime monotime.Time
	pathChallenges [][8]byte // length is implicitly limited by exponential backoff
	nextProbeTime  monotime.Time
	validated      bool
	rcvdNonProbing bool
	// Cuven: R18 handover patch (cuven_eager.go): the bytes received from this address, for the anti-amplification
	// limit when the connection moves here before the path is validated.
	rcvdBytes protocol.ByteCount
}

type pathManager struct {
	nextPathID pathID
	// ordered by lastPacketTime, with the most recently used path at the end
	paths []*path

	getConnID    func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID func(pathID)

	logger utils.Logger

	// Cuven: R18 handover patch (cuven_eager.go). eager: switch on a non-probing packet before the path is
	// validated (Config.MigrateBeforeValidation). unvalidatedActive is the path the connection moved to that way,
	// until its PATH_RESPONSE arrives; lastValidated the address the connection left for it.
	eager             bool
	unvalidatedActive *path
	lastValidated     net.Addr
}

func newPathManager(
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	logger utils.Logger,
) *pathManager {
	return &pathManager{
		paths:        make([]*path, 0, maxPaths+1),
		getConnID:    getConnID,
		retireConnID: retireConnID,
		logger:       logger,
	}
}

// Returns a path challenge frame if one should be sent.
// May return nil.
// The path must have been created by GetOrCreatePath.
func (pm *pathManager) HandlePacket(
	remoteAddr net.Addr,
	t monotime.Time,
	pathChallenge *wire.PathChallengeFrame, // may be nil if the packet didn't contain a PATH_CHALLENGE
	isNonProbing bool,
) (_ protocol.ConnectionID, _ []ackhandler.Frame, shouldSwitch bool) {
	var p *path
	for i, path := range pm.paths {
		if addrsEqual(path.addr, remoteAddr) {
			p = path
			p.lastPacketTime = t
			if isNonProbing {
				path.rcvdNonProbing = true
			}
			if pm.logger.Debug() {
				pm.logger.Debugf("received packet for path %s, validated: %t", remoteAddr, path.validated)
			}
			shouldSwitch = (path.validated || pm.eager) && path.rcvdNonProbing // Cuven: eager, see cuven_eager.go
			if i != len(pm.paths)-1 {
				// move the path to the end of the list
				pm.paths = slices.Delete(pm.paths, i, i+1)
				pm.paths = append(pm.paths, p)
			}
			// Nothing to send:
			// * the packet didn't contain a PATH_CHALLENGE, and
			// * the path does not need a probe (already validated, or still inside the backoff).
			if pathChallenge == nil && (path.validated || t.Before(path.nextProbeTime)) {
				return protocol.ConnectionID{}, nil, shouldSwitch
			}
			break
		}
	}

	if p == nil {
		return protocol.ConnectionID{}, nil, shouldSwitch
	}

	connID, ok := pm.getConnID(p.id)
	if !ok {
		pm.logger.Debugf("skipping validation of new path %s since no connection ID is available", remoteAddr)
		return protocol.ConnectionID{}, nil, shouldSwitch
	}

	frames := make([]ackhandler.Frame, 0, 2)
	// Probe an unvalidated path with a new PATH_CHALLENGE:
	// * sent on the next packet once nextProbeTime has passed, and
	// * repeated until a PATH_RESPONSE arrives, ignoring ACKs and loss.
	if !p.validated && !t.Before(p.nextProbeTime) {
		backoffFactor := 1 << len(p.pathChallenges)
		p.nextProbeTime = t.Add(utils.DefaultInitialRTT * time.Duration(backoffFactor))
		var b [8]byte
		rand.Read(b[:])
		p.pathChallenges = append(p.pathChallenges, b)
		frames = append(frames, ackhandler.Frame{
			Frame:   &wire.PathChallengeFrame{Data: b},
			Handler: emptyHandler{},
		})
		pm.logger.Debugf("enqueueing PATH_CHALLENGE for new path %s", remoteAddr)
	}
	if pathChallenge != nil {
		frames = append(frames, ackhandler.Frame{
			Frame:   &wire.PathResponseFrame{Data: pathChallenge.Data},
			Handler: emptyHandler{},
		})
	}
	return connID, frames, shouldSwitch
}

// GetOrCreatePath returns the ID of the path for the remote address, creating the path if necessary.
// It returns false if the path limit is reached.
func (pm *pathManager) GetOrCreatePath(remoteAddr net.Addr, t monotime.Time) (_ pathID, isNew, ok bool) {
	for _, p := range pm.paths {
		if addrsEqual(p.addr, remoteAddr) {
			return p.id, false, true
		}
	}

	// new path while already at maxPaths
	if len(pm.paths) >= maxPaths {
		// ignore it if the oldest path received a packet within pathTimeout
		if pm.paths[0].lastPacketTime.Add(pathTimeout).After(t) {
			if pm.logger.Debug() {
				pm.logger.Debugf("received packet for previously unseen path %s, but already have %d paths", remoteAddr, len(pm.paths))
			}
			return invalidPathID, false, false
		}
		// evict the oldest path, if the last packet was received more than pathTimeout ago
		pm.retireConnID(pm.paths[0].id)
		pm.paths = pm.paths[1:]
	}

	p := &path{
		id:             pm.nextPathID,
		addr:           remoteAddr,
		lastPacketTime: t,
		nextProbeTime:  t,
		pathChallenges: make([][8]byte, 0, 2),
		// Cuven: the address the connection left before validating the next one stays validated, so a packet
		// that brings it back (RFC 9000, section 9.3.3) is followed at once and without the 3x limit.
		validated: pm.lastValidated != nil && addrsEqual(pm.lastValidated, remoteAddr),
	}
	pm.nextPathID++
	pm.paths = append(pm.paths, p)
	return p.id, true, true
}

func (pm *pathManager) HandlePathResponseFrame(f *wire.PathResponseFrame) (activeValidated bool) {
	// Cuven: the path the connection already moved to (cuven_eager.go).
	if p := pm.unvalidatedActive; p != nil && slices.Contains(p.pathChallenges, f.Data) {
		p.validated = true
		p.pathChallenges = nil
		pm.unvalidatedActive = nil
		pm.lastValidated = nil
		pm.logger.Debugf("active path %s validated", p.addr)
		return true
	}
	for _, p := range pm.paths {
		if slices.Contains(p.pathChallenges, f.Data) {
			// path validated
			p.validated = true
			p.pathChallenges = nil
			pm.logger.Debugf("path %s validated", p.addr)
			break
		}
	}
	return false
}

// SwitchToPath is called when the connection switches to a new path
//
// Cuven: it reports whether that path was validated and what was received on it; an unvalidated one (eager) is kept
// as unvalidatedActive so that its PATH_RESPONSE can still validate it, and old, the address the connection leaves,
// is remembered as validated.
func (pm *pathManager) SwitchToPath(addr, old net.Addr) (validated bool, rcvd protocol.ByteCount) {
	validated = true
	pm.unvalidatedActive = nil
	// retire all other paths
	for _, path := range pm.paths {
		if addrsEqual(path.addr, addr) {
			pm.logger.Debugf("switching to path %d (%s)", path.id, addr)
			validated, rcvd = path.validated, path.rcvdBytes
			if !path.validated {
				pm.unvalidatedActive = path
			}
			continue
		}
		pm.retireConnID(path.id)
	}
	clear(pm.paths)
	pm.paths = pm.paths[:0]
	if validated {
		pm.lastValidated = nil
	} else if pm.lastValidated == nil {
		// A second unvalidated move keeps the address that was validated last.
		pm.lastValidated = old
	}
	return validated, rcvd
}

// Cuven: AddReceivedBytes counts a packet from a path that is not the active one (cuven_eager.go).
func (pm *pathManager) AddReceivedBytes(addr net.Addr, n protocol.ByteCount) {
	for _, p := range pm.paths {
		if addrsEqual(p.addr, addr) {
			p.rcvdBytes += n
			return
		}
	}
}

// Cuven: ActiveProbe returns the next PATH_CHALLENGE for the path the connection moved to before validating it,
// when one is due: the first went out when the path appeared; later ones follow with the same backoff as for any
// path, on packets from that path, until its PATH_RESPONSE arrives.
func (pm *pathManager) ActiveProbe(t monotime.Time) (ackhandler.Frame, bool) {
	p := pm.unvalidatedActive
	if p == nil || t.Before(p.nextProbeTime) {
		return ackhandler.Frame{}, false
	}
	if len(p.pathChallenges) >= 8 {
		p.pathChallenges = p.pathChallenges[1:]
	}
	backoffFactor := 1 << min(len(p.pathChallenges), 6)
	p.nextProbeTime = t.Add(utils.DefaultInitialRTT * time.Duration(backoffFactor))
	var b [8]byte
	rand.Read(b[:])
	p.pathChallenges = append(p.pathChallenges, b)
	return ackhandler.Frame{Frame: &wire.PathChallengeFrame{Data: b}, Handler: emptyHandler{}}, true
}

func addrsEqual(addr1, addr2 net.Addr) bool {
	if addr1 == nil || addr2 == nil {
		return false
	}
	a1, ok1 := addr1.(*net.UDPAddr)
	a2, ok2 := addr2.(*net.UDPAddr)
	if ok1 && ok2 {
		return a1.IP.Equal(a2.IP) && a1.Port == a2.Port
	}
	return addr1.String() == addr2.String()
}
