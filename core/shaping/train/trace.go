package train

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

const (
	// MaxTracePackets bounds the packets read from one trace or capture.
	MaxTracePackets = 5_000_000
	// MaxTargetSize is the largest UDP payload a target packet may report.
	MaxTargetSize = 65535 - 8
	maxLineLength = 1024
	maxTimeMS     = 1e12
)

// Up and Down name the two directions of a trace. Up is client to server.
const (
	Up   = cuventransport.ClientToServer
	Down = cuventransport.ServerToClient
)

// Packet is one datagram of a trace. For a target trace Size is the UDP
// payload length an observer sees; for a workload it is the length of the
// payload Cuven seals (a WireGuard message or a probe token).
type Packet struct {
	Time time.Duration // Since an arbitrary origin.
	Dir  cuventransport.Direction
	Size int
	Kind cuventransport.Kind
}

// Trace is a time-ordered packet sequence.
type Trace []Packet

// ReadTargetCSV reads a target trace in the form "t_ms,dir,size", one packet
// per line, where t_ms is a time in milliseconds, dir is "up" (client to
// server) or "down", and size is the UDP payload length. A header line whose
// first field is "t_ms", blank lines and lines starting with '#' are skipped.
// Packets are returned sorted by time.
func ReadTargetCSV(r io.Reader) (Trace, error) {
	return readCSV(r, false)
}

// ReadWorkloadCSV reads a workload in the form "t_ms,dir,size[,kind]" where
// size is the Cuven payload length (1 to cuventransport.MaxPayloadSize) and
// kind is "data" (the default), "probe" (up, 16 bytes) or "probeack" (down,
// 16 bytes).
func ReadWorkloadCSV(r io.Reader) (Trace, error) {
	return readCSV(r, true)
}

func readCSV(r io.Reader, workload bool) (Trace, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 256), maxLineLength)
	var trace Trace
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || text[0] == '#' {
			continue
		}
		fields := strings.Split(text, ",")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		if len(trace) == 0 && strings.EqualFold(fields[0], "t_ms") {
			continue
		}
		packet, err := parseRecord(fields, workload)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(trace) == MaxTracePackets {
			return nil, fmt.Errorf("trace has more than %d packets", MaxTracePackets)
		}
		trace = append(trace, packet)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("line %d: longer than %d bytes", line+1, maxLineLength)
		}
		return nil, err
	}
	if len(trace) == 0 {
		return nil, errors.New("trace has no packets")
	}
	sortTrace(trace)
	return trace, nil
}

func parseRecord(fields []string, workload bool) (Packet, error) {
	if len(fields) != 3 && !(workload && len(fields) == 4) {
		return Packet{}, errors.New("want fields t_ms,dir,size")
	}
	ms, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(ms) || math.Abs(ms) > maxTimeMS {
		return Packet{}, errors.New("invalid t_ms")
	}
	var packet Packet
	packet.Time = time.Duration(math.Round(ms * float64(time.Millisecond)))
	switch strings.ToLower(fields[1]) {
	case "up":
		packet.Dir = Up
	case "down":
		packet.Dir = Down
	default:
		return Packet{}, errors.New("dir must be up or down")
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil {
		return Packet{}, errors.New("invalid size")
	}
	packet.Size = size
	packet.Kind = cuventransport.Data
	if !workload {
		if size < 1 || size > MaxTargetSize {
			return Packet{}, errors.New("size out of range")
		}
		return packet, nil
	}
	if len(fields) == 4 {
		switch strings.ToLower(fields[3]) {
		case "data", "":
		case "probe":
			packet.Kind = cuventransport.Probe
		case "probeack":
			packet.Kind = cuventransport.ProbeAck
		default:
			return Packet{}, errors.New("kind must be data, probe or probeack")
		}
	}
	if !validWorkload(packet) {
		return Packet{}, errors.New("size out of range for kind and direction")
	}
	return packet, nil
}

// validWorkload applies the payload rules of the Cuven codec.
func validWorkload(p Packet) bool {
	switch p.Kind {
	case cuventransport.Data:
		return p.Size >= 1 && p.Size <= cuventransport.MaxPayloadSize
	case cuventransport.Probe:
		return p.Dir == Up && p.Size == cuventransport.TokenSize
	case cuventransport.ProbeAck:
		return p.Dir == Down && p.Size == cuventransport.TokenSize
	}
	return false
}

// WriteCSV writes a trace in the format ReadTargetCSV and ReadWorkloadCSV
// read. Kinds are written only when withKind is set.
func WriteCSV(w io.Writer, trace Trace, withKind bool) error {
	out := bufio.NewWriter(w)
	if withKind {
		out.WriteString("t_ms,dir,size,kind\n")
	} else {
		out.WriteString("t_ms,dir,size\n")
	}
	var buf []byte
	for _, p := range trace {
		buf = strconv.AppendFloat(buf[:0], float64(p.Time)/float64(time.Millisecond), 'f', -1, 64)
		if p.Dir == Up {
			buf = append(buf, ",up,"...)
		} else {
			buf = append(buf, ",down,"...)
		}
		buf = strconv.AppendInt(buf, int64(p.Size), 10)
		if withKind {
			switch p.Kind {
			case cuventransport.Probe:
				buf = append(buf, ",probe"...)
			case cuventransport.ProbeAck:
				buf = append(buf, ",probeack"...)
			default:
				buf = append(buf, ",data"...)
			}
		}
		buf = append(buf, '\n')
		out.Write(buf)
	}
	return out.Flush()
}

func sortTrace(trace Trace) {
	slices.SortStableFunc(trace, func(a, b Packet) int {
		switch {
		case a.Time < b.Time:
			return -1
		case a.Time > b.Time:
			return 1
		}
		return 0
	})
}
