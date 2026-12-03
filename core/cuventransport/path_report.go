package cuventransport

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// DESIGN12-U3c: relay-reported path statistics. After NEG bit prs the relay
// may put one report TLV in the padding of a downstream DataReport envelope
// (kind 7, WP-PQ's codec) that the size policy had already padded: no new
// packet and no size change, at most one per ReportInterval, only towards a
// client that asked, never to addresses, and the relay logs nothing. This file
// holds the TLV and the emitter's pacing; the codec kind and the hooks in the
// relay's send path belong to WP-PQ and WP-NEG.

// PathReport is what the relay knows about its downstream path to one
// client. Counters are since the session started.
type PathReport struct {
	PacketsSent uint32
	PacketsLost uint32
	CwndBytes   uint32
	PacingBps   uint64 // bytes per second; 0 when unknown
	SRTT        time.Duration
	CC          uint8 // congestion controller: 0 unknown, 1 Cubic, 2 Reno, 3 BBR
}

// maxCC is the largest controller code this version knows.
const maxCC = 3

// pathReportType is the TLV type of a PathReport; pathReportLen its value
// length. The TLV is type (1 byte), length (1 byte), value.
const (
	pathReportType = 1
	pathReportLen  = 4 + 4 + 4 + 8 + 4 + 1
	// PathReportSize is the whole TLV: it fits in any envelope padded by at
	// least ReportMinPadding bytes.
	PathReportSize   = 2 + pathReportLen
	ReportMinPadding = 32
	// ReportInterval is the most often a report goes out (one per window
	// of the throttle classifier).
	ReportInterval = 10 * time.Second
	// ReportWithin is how long after a request the relay may answer.
	ReportWithin = 2 * time.Second
)

// AppendPathReport appends the report's TLV to b. It clamps PacketsLost to
// PacketsSent and an unknown controller to 0.
func AppendPathReport(b []byte, r PathReport) []byte {
	r.PacketsLost = min(r.PacketsLost, r.PacketsSent)
	if r.CC > maxCC {
		r.CC = 0
	}
	b = append(b, pathReportType, pathReportLen)
	b = binary.BigEndian.AppendUint32(b, r.PacketsSent)
	b = binary.BigEndian.AppendUint32(b, r.PacketsLost)
	b = binary.BigEndian.AppendUint32(b, r.CwndBytes)
	b = binary.BigEndian.AppendUint64(b, r.PacingBps)
	srttMicros := min(max(r.SRTT.Microseconds(), 0), 1<<32-1)
	b = binary.BigEndian.AppendUint32(b, uint32(srttMicros))
	return append(b, r.CC)
}

var errPathReport = errors.New("cuventransport: malformed path report")

// ParsePathReport reads a report TLV from the start of b (the padding of a
// DataReport envelope); bytes after it are ignored padding. A wrong type or
// length is an error, so a client never reads random padding as a report.
func ParsePathReport(b []byte) (PathReport, error) {
	if len(b) < PathReportSize || b[0] != pathReportType || b[1] != pathReportLen {
		return PathReport{}, errPathReport
	}
	v := b[2:PathReportSize]
	r := PathReport{
		PacketsSent: binary.BigEndian.Uint32(v[0:]),
		PacketsLost: binary.BigEndian.Uint32(v[4:]),
		CwndBytes:   binary.BigEndian.Uint32(v[8:]),
		PacingBps:   binary.BigEndian.Uint64(v[12:]),
		SRTT:        time.Duration(binary.BigEndian.Uint32(v[20:])) * time.Microsecond,
		CC:          v[24],
	}
	if r.PacketsLost > r.PacketsSent {
		return PathReport{}, errPathReport
	}
	if r.CC > maxCC {
		r.CC = 0 // a controller a newer relay knows: unknown here, not an error
	}
	return r, nil
}

// PathReporter paces one session's reports on the relay. The send path asks
// Take for each downstream Data envelope with the padding the size policy
// chose; Take says whether this envelope may carry the pending report. It is
// safe for concurrent use.
type PathReporter struct {
	mu        sync.Mutex
	requested time.Time // zero: no pending request
	last      time.Time
}

// Request records the client's request (carried by its own DataReport
// envelope). A request while a fresh one is pending, or within
// ReportInterval of the last report, is ignored; a pending request older than
// ReportWithin has lapsed and is replaced.
func (p *PathReporter) Request(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.requested.IsZero() && now.Sub(p.requested) <= ReportWithin {
		return // a fresh request is pending
	}
	if !p.last.IsZero() && now.Sub(p.last) < ReportInterval {
		p.requested = time.Time{}
		return
	}
	p.requested = now
}

// Take reports whether an envelope sent at now with padding bytes of padding
// carries the report: only while a request is pending and fresh, and only in
// an envelope already padded by at least ReportMinPadding bytes. A request
// that finds no such envelope within ReportWithin lapses: the relay never
// pads an envelope, or sends one, for a report.
func (p *PathReporter) Take(now time.Time, padding int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.requested.IsZero() {
		return false
	}
	if now.Sub(p.requested) > ReportWithin {
		p.requested = time.Time{}
		return false
	}
	if padding < ReportMinPadding {
		return false
	}
	p.requested, p.last = time.Time{}, now
	return true
}
