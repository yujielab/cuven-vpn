package speedtest

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// ServerTimingMetric is one metric of a Server-Timing header (W3C Server
// Timing).
type ServerTimingMetric struct {
	Name string
	// Duration is the dur parameter in milliseconds; HasDuration is false
	// when it is missing, malformed or negative.
	Duration    float64
	HasDuration bool
}

// ParseServerTiming returns the metrics of a header value such as
// `cuven;dur=0.042, other;desc="a,b";dur=3`, in order, as ServerTiming.swift
// does. Commas and semicolons inside quoted strings do not split.
func ParseServerTiming(header string) []ServerTimingMetric {
	if header == "" {
		return nil
	}
	var metrics []ServerTimingMetric
	for _, entry := range splitQuoted(header, ',') {
		parts := splitQuoted(entry, ';')
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		metric := ServerTimingMetric{Name: name}
		for _, parameter := range parts[1:] {
			key, value, ok := strings.Cut(parameter, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "dur") {
				continue
			}
			ms, err := strconv.ParseFloat(unquote(strings.TrimSpace(value)), 64)
			if err == nil && !math.IsNaN(ms) && !math.IsInf(ms, 0) && ms >= 0 {
				metric.Duration, metric.HasDuration = ms, true
			}
			break
		}
		metrics = append(metrics, metric)
	}
	return metrics
}

// ServerTimingDuration returns the dur of the first metric named metric
// (names compare without case), in milliseconds.
func ServerTimingDuration(header, metric string) (float64, bool) {
	for _, m := range ParseServerTiming(header) {
		if strings.EqualFold(m.Name, metric) {
			return m.Duration, m.HasDuration
		}
	}
	return 0, false
}

// LatencyMs returns one round trip in milliseconds: rtt minus the relay's
// own time from the cuven metric of serverTiming, when present, and never
// below 0. False for a negative rtt.
func LatencyMs(rtt time.Duration, serverTiming string) (float64, bool) {
	if rtt < 0 {
		return 0, false
	}
	ms := rtt.Seconds() * 1000
	if server, ok := ServerTimingDuration(serverTiming, "cuven"); ok {
		ms -= server
	}
	return max(0, ms), true
}

// splitQuoted splits text on separator outside quoted strings.
func splitQuoted(text string, separator byte) []string {
	var parts []string
	start, quoted, escaped := 0, false, false
	for i := range len(text) {
		c := text[i]
		switch {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case !quoted && c == separator:
			parts = append(parts, text[start:i])
			start = i + 1
		}
	}
	return append(parts, text[start:])
}

// unquote returns a quoted-string's content, and a token as it is.
func unquote(value string) string {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}
	var b strings.Builder
	escaped := false
	for i := 1; i < len(value)-1; i++ {
		c := value[i]
		switch {
		case escaped:
			b.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
