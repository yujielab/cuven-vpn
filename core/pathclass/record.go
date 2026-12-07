package pathclass

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Record is a labelled window as one JSON line, the exchange format of the path lab: the Sim and the real-time
// calibration probe write it, cmd/cuven-throttle-train reads it. Source says which produced it ("sim" or
// "realtime").
type Record struct {
	Source string `json:"source"`
	Cell   string `json:"cell"`
	// Run tells runs of one cell apart (the Sim's seed); absent in records written before 2026-12-06.
	Run       uint64 `json:"run,omitempty"`
	Class     Class  `json:"class"`
	ElapsedMs int64  `json:"elapsed_ms"`
	Sent      uint64 `json:"sent"`
	Lost      uint64 `json:"lost"`
	Received  uint64 `json:"received"`
	Missing   uint64 `json:"missing"`
	Bytes     uint64 `json:"bytes"`
	SRTTUs    int64  `json:"srtt_us"`
	MinRTTUs  int64  `json:"min_rtt_us"`
}

// RecordOf returns l as a record from source.
func RecordOf(source string, l Labelled) Record {
	w := l.Window
	return Record{Source: source, Cell: l.Cell, Run: l.Run, Class: l.Class, ElapsedMs: w.Elapsed.Milliseconds(),
		Sent: w.Sent, Lost: w.Lost, Received: w.Received, Missing: w.Missing, Bytes: w.Bytes,
		SRTTUs: w.SRTT.Microseconds(), MinRTTUs: w.MinRTT.Microseconds()}
}

// Labelled returns the record as a labelled window.
func (r Record) Labelled() Labelled {
	return Labelled{Cell: r.Cell, Run: r.Run, Class: r.Class, Window: Window{
		Elapsed: time.Duration(r.ElapsedMs) * time.Millisecond, Sent: r.Sent, Lost: r.Lost, Received: r.Received,
		Missing: r.Missing, Bytes: r.Bytes, SRTT: time.Duration(r.SRTTUs) * time.Microsecond,
		MinRTT: time.Duration(r.MinRTTUs) * time.Microsecond,
	}}
}

// ReadRecords reads JSON lines of records.
func ReadRecords(r io.Reader) ([]Record, error) {
	var out []Record
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for line := 1; scanner.Scan(); line++ {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		switch rec.Class {
		case Clean, Queue, Policed, Lossy, Held:
		default:
			return nil, fmt.Errorf("line %d: unknown class %q", line, rec.Class)
		}
		out = append(out, rec)
	}
	return out, scanner.Err()
}
