package main

import (
	"os"
	"strings"
	"testing"
)

const fixture = "\uFEFF# confusables.txt\n# Version: 18.0.0\n#\n" +
	"0430 ;\t0061 ;\tMA\t# ( а → a ) CYRILLIC SMALL LETTER A → LATIN SMALL LETTER A\n\n" +
	"0440 ;\t0070 ;\tMA\t# ( р → p )\n" +
	"0443 ;\t0079 ;\tMA\t# ( у → y )\n" +
	"04CF ;\t006C ;\tMA\t# ( ӏ → l )\n" +
	"2474 ;\t0028 0031 0029 ;\tMA\t# ( ⑴ → (1) )\n"

func skeleton(table map[rune][]rune, s string) string {
	var b strings.Builder
	for _, r := range s {
		if t, ok := table[r]; ok {
			b.WriteString(string(t))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestBuildConfusables(t *testing.T) {
	out, n, err := buildConfusables(strings.NewReader(fixture))
	if err != nil || n != 5 {
		t.Fatalf("%d mappings, %v", n, err)
	}
	table, err := parseSkeletonTable(out)
	if err != nil {
		t.Fatal(err)
	}
	// Built from the parsed table at test time: replacing letters of a fictional word with their mapped sources
	// gives back the word.
	fictional := []rune("plaply")
	for i, r := range fictional {
		for source, target := range table {
			if len(target) == 1 && target[0] == r {
				fictional[i] = source
				break
			}
		}
	}
	if got := skeleton(table, string(fictional)); got != "plaply" {
		t.Fatalf("skeleton %q", got)
	}
	if !strings.Contains(string(out), "Unicode 18.0.0") || !strings.Contains(string(out), "2474\t0028 0031 0029\n") {
		t.Fatalf("table:\n%s", out)
	}
	for name, bad := range map[string]string{
		"two fields": "# Version: 1\n0430 ; 0061\n",
		"not MA":     "# Version: 1\n0430 ; 0061 ; SL\n",
		"surrogate":  "# Version: 1\nD800 ; 0061 ; MA\n",
		"twice":      "# Version: 1\n0430 ; 0061 ; MA\n0430 ; 0062 ; MA\n",
		"no version": "0430 ; 0061 ; MA\n",
	} {
		if _, _, err := buildConfusables(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// handPickedBeyondUTS39 are the hand-picked look-alikes of confusables.txt that UTS #39 does not map to the same
// ASCII letter (it maps them to other Latin look-alikes, or not at all). A look-alike rule built on the table must
// keep them (the union), or it loses these spoofs.
var handPickedBeyondUTS39 = map[string]bool{"в": true, "к": true, "м": true, "т": true, "β": true, "ε": true, "η": true, "κ": true, "τ": true, "χ": true, "ω": true, "ᴅ": true}

// The committed table parses, has Unicode 18's size, and agrees with every hand-picked entry of confusables.txt
// (the small list the cleaner uses today) except the known ones above.
func TestCommittedSkeletonTable(t *testing.T) {
	data, err := os.ReadFile("../../" + confusablesOut)
	if err != nil {
		t.Fatal(err)
	}
	table, err := parseSkeletonTable(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(table) < 6000 || len(table) > maxConfusables {
		t.Fatalf("%d mappings", len(table))
	}
	small, err := os.ReadFile("../../exempt/clean/data/confusables.txt")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(string(small), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		source, ascii, _ := strings.Cut(line, "\t")
		if got := skeleton(table, source); (got == ascii) == handPickedBeyondUTS39[source] {
			t.Errorf("%q: UTS #39 gives %q, the hand-picked list %q; update handPickedBeyondUTS39", source, got, ascii)
		}
		checked++
	}
	if checked < 20 {
		t.Fatalf("checked %d entries", checked)
	}
	// Property: every mapping whose prototype is one ASCII letter or digit gives that prototype, and the skeleton is
	// idempotent; most lowercase ASCII letters have single-code-point sources.
	covered := map[rune]bool{}
	for source, target := range table {
		if len(target) == 1 && target[0] < 0x80 && (target[0] >= 'a' && target[0] <= 'z' || target[0] >= '0' && target[0] <= '9') {
			if got := skeleton(table, string(source)); got != string(target) {
				t.Errorf("%04X: skeleton %q, want %q", source, got, string(target))
			}
			covered[target[0]] = true
		}
	}
	letters := 0
	for c := 'a'; c <= 'z'; c++ {
		if covered[c] {
			letters++
		}
	}
	if letters < 20 {
		t.Errorf("only %d ASCII letters have single-code-point sources", letters)
	}
	if word := "examplebrand"; skeleton(table, word) != skeleton(table, skeleton(table, word)) {
		t.Error("skeleton is not idempotent")
	}
}
