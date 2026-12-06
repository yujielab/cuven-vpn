//go:build fieldlab && advlab

package fieldlab

import (
	"bufio"
	"bytes"
	"strings"
)

// TunnelMarker is the line a client helper prints on stderr once its harness
// steps (flags, setup and key files) are done and the row's own code starts:
// any failure after it is the protocol's, not the runner's.
const TunnelMarker = "fieldlab: tunnel start"

// ClientExitFlag classifies a client helper that exited non-zero, from its
// stderr: a crash (a "panic:" or "fatal error:" line, on any goroutine) or
// any exit after TunnelMarker is a flag on the row ("client crashed: <first
// line>"), kept at 0; otherwise ("") it is a harness failure.
func ClientExitFlag(stderr []byte) string {
	var crash, last string
	marked := false
	sc := bufio.NewScanner(bytes.NewReader(stderr))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == TunnelMarker:
			marked = true
		case crash == "" && (strings.HasPrefix(line, "panic:") || strings.HasPrefix(line, "fatal error:")):
			crash = line
		case line != "":
			last = line
		}
	}
	switch {
	case crash != "":
		return "client crashed: " + crash
	case marked:
		return "client exited after the tunnel started: " + last
	}
	return ""
}
