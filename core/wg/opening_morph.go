package wg

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Flight morphing (DESIGN15 I2a, WP-OPEN; 实验性, off by default). For the first records of a carrier the
// opening scheduler pads each record toward a size template of "a browser loading this relay's decoy", so the
// opening looks like that page load rather than like a tunnel's handshake. The template comes from the
// flight-profile module (built in, or measured by the relay itself and sent after authorization, memory only) and
// is varied per relay by HMAC(pin ‖ host, "cuven/flight"), so the fleet shares no single shape. Morphing only
// ever adds padding: a record is never shorter than unmorphed, and the bytes it adds are charged to the cover
// budget (cover.SourceMorph) and bounded by FlightTemplate.MaxExtra.

// Flight template bounds (the flight-profile module's: ≤ 16 KiB).
const (
	maxFlightRecords = 64
	maxRecordSize    = 16384
	// maxMorphExtra bounds the extra bytes over the unmorphed opening, in percent.
	maxMorphExtra = 200
)

// FlightRecord is one record of a template: its direction (true: client to relay) and its length.
type FlightRecord struct {
	Up   bool
	Size int
}

// FlightTemplate is an opening size template.
type FlightTemplate struct {
	Records []FlightRecord
	// MaxExtra is the most bytes morphing adds, in percent of the unmorphed opening's bytes.
	MaxExtra int
}

// Validate checks a template's bounds.
func (t *FlightTemplate) Validate() error {
	if len(t.Records) == 0 || len(t.Records) > maxFlightRecords {
		return fmt.Errorf("flight template: %d records", len(t.Records))
	}
	if t.MaxExtra < 0 || t.MaxExtra > maxMorphExtra {
		return fmt.Errorf("flight template: extra %d %%", t.MaxExtra)
	}
	for i, r := range t.Records {
		if r.Size < 1 || r.Size > maxRecordSize {
			return fmt.Errorf("flight template: record %d size %d", i, r.Size)
		}
	}
	return nil
}

var errMorphOff = errors.New("morph off")

// flightVariation returns the per-relay factor, in per mille within [900, 1100], that scales a template's sizes.
func flightVariation(pin []byte, host string) int {
	mac := hmac.New(sha256.New, append(append([]byte(nil), pin...), host...))
	mac.Write([]byte("cuven/flight"))
	return 900 + int(binary.BigEndian.Uint16(mac.Sum(nil))%201)
}

// morphPlan pads an opening. Each Next call takes one record the carrier is about to send or has received (its
// direction and unmorphed length) and returns the length to send it at: the template's size at that position
// (scaled by the relay's variation) when larger and within the extra budget, else unchanged. Records past the
// template are unchanged. It is not safe for concurrent use: the carrier's writer owns it.
type morphPlan struct {
	tmpl      []FlightRecord
	variation int
	next      int // Index into tmpl of the next record of either direction.
	base      int // Unmorphed bytes seen so far.
	added     int // Bytes morphing added so far.
	maxExtra  int
}

// newMorphPlan returns a plan for a relay, or errMorphOff when tmpl is nil or invalid.
func newMorphPlan(tmpl *FlightTemplate, pin []byte, host string) (*morphPlan, error) {
	if tmpl == nil || tmpl.Validate() != nil {
		return nil, errMorphOff
	}
	return &morphPlan{tmpl: tmpl.Records, variation: flightVariation(pin, host), maxExtra: tmpl.MaxExtra}, nil
}

// Next returns the morphed length of a record of size bytes in direction up, at least size.
func (p *morphPlan) Next(up bool, size int) int {
	if p == nil || p.next >= len(p.tmpl) {
		return size
	}
	p.base += size
	// The budget grows with the opening: MaxExtra percent of what was sent unmorphed.
	extra := p.base*p.maxExtra/100 - p.added
	want := size
	// Align to the template's next record in the same direction.
	for p.next < len(p.tmpl) && p.tmpl[p.next].Up != up {
		p.next++
	}
	if p.next < len(p.tmpl) {
		target := p.tmpl[p.next].Size * p.variation / 1000
		if target > size && target-size <= extra {
			want = min(target, maxRecordSize)
		}
		p.next++
	}
	p.added += want - size
	return want
}

// Added returns the bytes morphing added, for the data ledger (cover.SourceMorph).
func (p *morphPlan) Added() int {
	if p == nil {
		return 0
	}
	return p.added
}
