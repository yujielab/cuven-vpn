package main

// The UTS #39 skeleton table (DESIGN12 U2, DESIGN13 C9). Unicode's confusables.txt maps each confusable code point
// to its prototype, a sequence of code points; the skeleton of a string is the NFD of the concatenated prototypes
// of its NFD. We ship a compact derived table, not the source file: one line per mapping,
//
//	<source hex><TAB><target hex, space-separated>
//
// sorted by source, after a header naming the Unicode version and the licence. The table is the single source for
// the domain-risk look-alike rules (N6) and tracker-core's homograph block (D13-C9); both build their skeletons from
// it. Unicode License v3; the notice is in the data-source ledger of cuven-licenses.
//
//	go run ./cmd/cuven-exempt-train -confusables confusables.txt

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// confusablesOut is where the table goes, relative to core/.
const confusablesOut = "exempt/clean/data/uts39/skeleton.txt"

// maxConfusables bounds the table: Unicode 18 has about 6,600 mappings.
const maxConfusables = 20000

// buildConfusables parses confusables.txt and returns the compact table.
func buildConfusables(src io.Reader) ([]byte, int, error) {
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	version := ""
	mappings := map[rune][]rune{}
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimPrefix(scanner.Text(), "\uFEFF")
		if v, ok := strings.CutPrefix(text, "# Version: "); ok {
			version = strings.TrimSpace(v)
		}
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		fields := strings.Split(text, ";")
		if len(fields) != 3 || strings.TrimSpace(fields[2]) != "MA" {
			return nil, 0, fmt.Errorf("line %d: want <source> ; <target> ; MA", line)
		}
		source, err := codePoints(fields[0])
		if err != nil || len(source) != 1 {
			return nil, 0, fmt.Errorf("line %d: source must be one code point", line)
		}
		target, err := codePoints(fields[1])
		if err != nil || len(target) == 0 || len(target) > 18 {
			return nil, 0, fmt.Errorf("line %d: bad target", line)
		}
		if _, dup := mappings[source[0]]; dup {
			return nil, 0, fmt.Errorf("line %d: %04X mapped twice", line, source[0])
		}
		mappings[source[0]] = target
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, err
	}
	if version == "" {
		return nil, 0, fmt.Errorf("no version line")
	}
	if len(mappings) == 0 || len(mappings) > maxConfusables {
		return nil, 0, fmt.Errorf("%d mappings", len(mappings))
	}
	sources := make([]rune, 0, len(mappings))
	for r := range mappings {
		sources = append(sources, r)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i] < sources[j] })
	var out bytes.Buffer
	fmt.Fprintf(&out, "# UTS #39 confusable prototypes, Unicode %s, derived from confusables.txt\n", version)
	out.WriteString("# (https://www.unicode.org/Public/security/latest/confusables.txt) by cmd/cuven-exempt-train.\n")
	out.WriteString("# Copyright © 1991-2026 Unicode, Inc. Unicode License v3: https://www.unicode.org/license.txt\n")
	out.WriteString("# Format: source code point <TAB> prototype code points, hexadecimal.\n")
	for _, r := range sources {
		fmt.Fprintf(&out, "%04X\t", r)
		for i, t := range mappings[r] {
			if i > 0 {
				out.WriteByte(' ')
			}
			fmt.Fprintf(&out, "%04X", t)
		}
		out.WriteByte('\n')
	}
	return out.Bytes(), len(mappings), nil
}

func codePoints(field string) ([]rune, error) {
	var out []rune
	for _, h := range strings.Fields(field) {
		v, err := strconv.ParseUint(h, 16, 32)
		if err != nil || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
			return nil, fmt.Errorf("bad code point %q", h)
		}
		out = append(out, rune(v))
	}
	return out, nil
}

// parseSkeletonTable reads the compact table back (for tests and for the tools that check it).
func parseSkeletonTable(data []byte) (map[rune][]rune, error) {
	table := map[rune][]rune{}
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		source, target, ok := strings.Cut(line, "\t")
		s, err1 := codePoints(source)
		t, err2 := codePoints(target)
		if !ok || err1 != nil || err2 != nil || len(s) != 1 || len(t) == 0 {
			return nil, fmt.Errorf("line %d: bad mapping", i+1)
		}
		table[s[0]] = t
	}
	return table, nil
}
