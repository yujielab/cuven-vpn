//go:build fieldlab

package fet

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
)

// Sample is one lab connection's first client data packet. The field lab's runner writes them as JSON Lines:
//
//	{"protocol":"ss2022","mode":"","transport":"tcp","payload":"<hex>"}
//
// Payload is the first data packet's TCP payload (or the first UDP datagram's payload), as the client sent it on a
// lab connection. Nothing else (no address, port, name or time) is part of a sample.
type Sample struct {
	Protocol  string `json:"protocol"`
	Mode      string `json:"mode,omitempty"` // a protocol's mode or carrier ("tcp-carrier", "junk", ...)
	Transport string `json:"transport"`      // "tcp" or "udp"
	Payload   string `json:"payload"`        // hex
}

// MaxPayload bounds a sample's first packet (a jumbo frame's payload is under 9 KB).
const MaxPayload = 16 << 10

// ReadSamples reads JSON Lines of Sample, refusing an unknown field, transport or an oversized payload.
func ReadSamples(r io.Reader) ([]Sample, error) {
	var out []Sample
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4*MaxPayload)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var s Sample
		dec := json.NewDecoder(strings.NewReader(text))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			return nil, fmt.Errorf("fet: line %d: %w", line, err)
		}
		if s.Protocol == "" || s.Transport != "tcp" && s.Transport != "udp" {
			return nil, fmt.Errorf("fet: line %d: protocol and transport tcp|udp are required", line)
		}
		if len(s.Payload) > 2*MaxPayload {
			return nil, fmt.Errorf("fet: line %d: payload over %d bytes", line, MaxPayload)
		}
		if _, err := hex.DecodeString(s.Payload); err != nil {
			return nil, fmt.Errorf("fet: line %d: payload: %w", line, err)
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// Row is one protocol (and mode)'s result.
type Row struct {
	Protocol  string `json:"protocol"`
	Mode      string `json:"mode,omitempty"`
	Transport string `json:"transport"`
	N         int    `json:"n"`
	// Flagged connections: the rule finds no exemption (UDP rows: none, §4.4).
	Flagged         int        `json:"flagged"`
	FlaggedShare    float64    `json:"flaggedShare"`
	FlaggedInterval [2]float64 `json:"flaggedInterval"` // Wilson 95 %
	// Blocked is the expected share of connections blocked: flagged × BlockProbability, the interval scaled the
	// same way (the probability is the paper's point estimate, taken as fixed).
	Blocked         float64    `json:"blocked"`
	BlockedInterval [2]float64 `json:"blockedInterval"`
	// Hypothetical is the flagged share if the rule applied to the first datagram of a UDP protocol too (Appendix
	// A: "the censor can enable their censorship for UDP"); equal to FlaggedShare on TCP rows.
	Hypothetical         float64    `json:"hypothetical"`
	HypotheticalInterval [2]float64 `json:"hypotheticalInterval"`
	// Saved counts the connections each exemption let through, by the first that holds in the paper's order.
	Saved map[string]int `json:"saved"`
}

// Table is the cell's output.
type Table struct {
	Label            string  `json:"label"`
	Source           string  `json:"source"`
	BlockProbability float64 `json:"blockProbability"`
	Rows             []Row   `json:"rows"`
}

// Report judges every sample and groups them by protocol, mode and transport. p is the block probability (use
// BlockProbability for the paper's figure).
func Report(samples []Sample, p float64) (*Table, error) {
	if p < 0 || p > 1 || math.IsNaN(p) {
		return nil, errors.New("fet: block probability outside [0, 1]")
	}
	type key struct{ protocol, mode, transport string }
	type acc struct {
		n, flagged, hyp int
		saved           map[string]int
	}
	groups := map[key]*acc{}
	for _, s := range samples {
		payload, err := hex.DecodeString(s.Payload)
		if err != nil {
			return nil, err
		}
		t := TCP
		if s.Transport == "udp" {
			t = UDP
		}
		v := Judge(t, payload)
		k := key{s.Protocol, s.Mode, s.Transport}
		a := groups[k]
		if a == nil {
			a = &acc{saved: map[string]int{}}
			groups[k] = a
		}
		a.n++
		if v.Flagged {
			a.flagged++
		} else {
			a.saved[v.First.String()]++
		}
		if v.Hypothetical {
			a.hyp++
		}
	}
	table := &Table{Label: Label, BlockProbability: p,
		Source: "Wu et al., How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic, USENIX Security 2023, Algorithm 1 (§4), p (§6.3)"}
	for k, a := range groups {
		share, lo, hi := wilson(a.flagged, a.n)
		hshare, hlo, hhi := wilson(a.hyp, a.n)
		table.Rows = append(table.Rows, Row{
			Protocol: k.protocol, Mode: k.mode, Transport: k.transport, N: a.n,
			Flagged: a.flagged, FlaggedShare: share, FlaggedInterval: [2]float64{lo, hi},
			Blocked: share * p, BlockedInterval: [2]float64{lo * p, hi * p},
			Hypothetical: hshare, HypotheticalInterval: [2]float64{hlo, hhi},
			Saved: a.saved,
		})
	}
	slices.SortFunc(table.Rows, func(a, b Row) int {
		return strings.Compare(a.Protocol+"\x00"+a.Mode+"\x00"+a.Transport, b.Protocol+"\x00"+b.Mode+"\x00"+b.Transport)
	})
	return table, nil
}

// wilson returns k/n and its Wilson score 95 % interval (0, 0, 1 for n = 0).
func wilson(k, n int) (share, lo, hi float64) {
	if n == 0 {
		return 0, 0, 1
	}
	const z = 1.959963984540054
	p, nf := float64(k)/float64(n), float64(n)
	den := 1 + z*z/nf
	mid := (p + z*z/(2*nf)) / den
	half := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf)) / den
	return p, max(0, mid-half), min(1, mid+half)
}

// Markdown renders the table with its label.
func (t *Table) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n%s; block probability %.3f once flagged.\n\n", t.Label, t.Source, t.BlockProbability)
	b.WriteString("| protocol | mode | transport | n | flagged (95 % CI) | expected blocked (95 % CI) | if applied to UDP | saved by |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	pct := func(x float64) string { return fmt.Sprintf("%.1f %%", 100*x) }
	for _, r := range t.Rows {
		var saved []string
		for name, n := range r.Saved {
			saved = append(saved, fmt.Sprintf("%s: %d", name, n))
		}
		slices.Sort(saved)
		hyp := "—"
		if r.Transport == "udp" {
			hyp = fmt.Sprintf("%s (%s–%s)", pct(r.Hypothetical), pct(r.HypotheticalInterval[0]), pct(r.HypotheticalInterval[1]))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %s (%s–%s) | %s (%s–%s) | %s | %s |\n", r.Protocol, r.Mode, r.Transport, r.N,
			pct(r.FlaggedShare), pct(r.FlaggedInterval[0]), pct(r.FlaggedInterval[1]),
			pct(r.Blocked), pct(r.BlockedInterval[0]), pct(r.BlockedInterval[1]), hyp, strings.Join(saved, ", "))
	}
	return b.String()
}
