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
	read := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4*MaxPayload)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		s, err := decodeSample(text)
		if err != nil {
			return nil, fmt.Errorf("fet: line %d: %w", line, err)
		}
		if !validName(s.Protocol) || s.Mode != "" && !validName(s.Mode) || s.Transport != "tcp" && s.Transport != "udp" {
			return nil, fmt.Errorf("fet: line %d: protocol and mode must match ^[a-z0-9][a-z0-9._-]{0,31}$ (mode may be empty), transport tcp|udp", line)
		}
		if len(s.Payload) > 2*MaxPayload {
			return nil, fmt.Errorf("fet: line %d: payload over %d bytes", line, MaxPayload)
		}
		if _, err := hex.DecodeString(s.Payload); err != nil {
			return nil, fmt.Errorf("fet: line %d: payload: %w", line, err)
		}
		out = append(out, s)
		read = line
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("fet: line %d: %w", read+1, err)
	}
	return out, nil
}

// decodeSample decodes one line: exactly one JSON object whose keys are Sample's, spelled exactly (encoding/json
// would match keys case-insensitively and ignore a second value on the line).
func decodeSample(text string) (Sample, error) {
	var s Sample
	dec := json.NewDecoder(strings.NewReader(text))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil {
		return s, err
	}
	if dec.More() {
		return s, errors.New("more than one value on the line")
	}
	if _, err := dec.Token(); err != io.EOF {
		return s, errors.New("more than one value on the line")
	}
	for k := range fields {
		switch k {
		case "protocol", "mode", "transport", "payload":
		default:
			return s, fmt.Errorf("unknown field %q", k)
		}
	}
	raw, _ := json.Marshal(fields)
	return s, json.Unmarshal(raw, &s)
}

// Row is one protocol (and mode)'s result.
type Row struct {
	Protocol  string `json:"protocol"`
	Mode      string `json:"mode,omitempty"`
	Transport string `json:"transport"`
	N         int    `json:"n"`
	// Applicable is false on UDP rows: the paper found the system TCP only (§4.4), so the flagged fields are absent
	// there (not a measured 0 %).
	Applicable bool `json:"applicable"`
	// Flagged connections: the rule finds no exemption.
	Flagged         *int        `json:"flagged,omitempty"`
	FlaggedShare    *float64    `json:"flaggedShare,omitempty"`
	FlaggedInterval *[2]float64 `json:"flaggedInterval,omitempty"` // Wilson 95 %
	// BlockWithin10 is the chance of at least one block within 10 connections, if the server is in an affected
	// range (§6): each connection to such a server is flagged with FlaggedShare and a flagged one blocked with p,
	// independently (§6.3), so 1 − (1 − FlaggedShare·p)^10. A point figure (no interval): p is the paper's point
	// estimate.
	BlockWithin10 *float64 `json:"blockWithin10IfAffected,omitempty"`
	// TCPRuleOnUDP is the share the TCP rule would flag if applied unchanged to the first UDP payload: not in the
	// paper (Appendix A only says the censor could extend to UDP); it flags every QUIC Initial, browsers' too. A
	// sensitivity note, not a verdict; equal to FlaggedShare on TCP rows.
	TCPRuleOnUDP         float64    `json:"tcpRuleOnUDPUnchanged"`
	TCPRuleOnUDPInterval [2]float64 `json:"tcpRuleOnUDPUnchangedInterval"`
	// Saved counts the connections each exemption let through, by the first that holds in the paper's order.
	Saved map[string]int `json:"saved"`
}

// Table is the cell's output.
type Table struct {
	Label            string  `json:"label"`
	Source           string  `json:"source"`
	BlockProbability float64 `json:"blockProbability"`
	Caveat           string  `json:"caveat"`
	Rows             []Row   `json:"rows"`
}

// Caveat qualifies the table in every output.
const Caveat = "The block chance assumes the server is in an affected range: the paper saw blocking only for servers " +
	"in specific data-center ranges (§6: 98 % of scanned addresses unaffected); each connection there is blocked " +
	"independently with p (§6.3), taken as the paper's point estimate; the 120–180 s blocking of the same client, " +
	"server and port that follows a block (§4.4) is not modelled. UDP rows are not flagged because the paper found the " +
	"system TCP only (§4.4). Ex1's bounds are inclusive as in Algorithm 1 (Figure 1(d) says strict; only ratios of " +
	"exactly 3.4 or 4.6 differ)."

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
	table := &Table{Label: Label, BlockProbability: p, Caveat: Caveat, Rows: []Row{},
		Source: "Wu et al., How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic, USENIX Security 2023, Algorithm 1 (§4), p (§6.3)"}
	for k, a := range groups {
		share, lo, hi := wilson(a.flagged, a.n)
		hshare, hlo, hhi := wilson(a.hyp, a.n)
		row := Row{
			Protocol: k.protocol, Mode: k.mode, Transport: k.transport, N: a.n,
			TCPRuleOnUDP: hshare, TCPRuleOnUDPInterval: [2]float64{hlo, hhi},
			Saved: a.saved,
		}
		if k.transport == "tcp" {
			flagged, within := a.flagged, 1-math.Pow(1-share*p, 10)
			row.Applicable = true
			row.Flagged, row.FlaggedShare, row.FlaggedInterval = &flagged, &share, &[2]float64{lo, hi}
			row.BlockWithin10 = &within
		}
		table.Rows = append(table.Rows, row)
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
	fmt.Fprintf(&b, "**%s**\n\n%s; p = %.3f.\n\n%s\n\n", t.Label, t.Source, t.BlockProbability, t.Caveat)
	b.WriteString("| protocol | mode | transport | n | flagged (Wilson 95 %) | chance of a block within 10 connections, if the server is in an affected range (§6) | saved by |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	pct := func(x float64) string { return fmt.Sprintf("%.1f %%", 100*x) }
	var udp []Row
	for _, r := range t.Rows {
		var saved []string
		for name, n := range r.Saved {
			saved = append(saved, fmt.Sprintf("%s: %d", name, n))
		}
		slices.Sort(saved)
		flagged, within := "— (TCP only)", "— (TCP only)"
		if r.Applicable {
			flagged = fmt.Sprintf("%s (%s–%s)", pct(*r.FlaggedShare), pct(r.FlaggedInterval[0]), pct(r.FlaggedInterval[1]))
			within = pct(*r.BlockWithin10)
		} else {
			udp = append(udp, r)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %s |\n", cell(r.Protocol), cell(r.Mode), r.Transport, r.N,
			flagged, within, strings.Join(saved, ", "))
	}
	if len(udp) > 0 {
		b.WriteString("\nSensitivity note, not a verdict: the TCP rule applied unchanged to UDP payloads (not in the paper: " +
			"Appendix A only says the censor could extend to UDP; applied unchanged it would also flag browsers' QUIC Initials).\n\n")
		b.WriteString("| protocol | mode | n | flagged (Wilson 95 %) |\n|---|---|---|---|\n")
		for _, r := range udp {
			fmt.Fprintf(&b, "| %s | %s | %d | %s (%s–%s) |\n", cell(r.Protocol), cell(r.Mode), r.N,
				pct(r.TCPRuleOnUDP), pct(r.TCPRuleOnUDPInterval[0]), pct(r.TCPRuleOnUDPInterval[1]))
		}
	}
	return b.String()
}

// cell escapes a Markdown table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ").Replace(s)
}

// validName reports whether a protocol or mode label matches ^[a-z0-9][a-z0-9._-]{0,31}$: short labels, so no
// address, host name with a colon or free text rides into the rows. (A host name of lowercase labels would match;
// the runner must use protocol names.)
func validName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}
