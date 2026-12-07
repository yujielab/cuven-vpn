package registry

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/modules"
)

const (
	registryFile = "../../REGISTRY.md"
	cuvenFile    = "../../third_party/quic-go/CUVEN.md"
	errorsFile   = "../../modules/errors.go"
	coreRoot     = "../.."
	iosRoot      = "../../../ios"
)

// row is one table row: its cells without backticks, and its line in REGISTRY.md.
type row struct {
	line  int
	cells []string
}

func (r row) key() string    { return r.cells[0] }
func (r row) status() string { return r.cells[len(r.cells)-1] }

// readTables returns every table of REGISTRY.md that follows a "<!-- table:name -->" marker.
func readTables(t *testing.T) map[string][]row {
	t.Helper()
	file, err := os.Open(registryFile)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	marker := regexp.MustCompile(`^<!-- table:([a-z]+) -->$`)
	tables := map[string][]row{}
	current, header := "", 0
	lines := bufio.NewScanner(file)
	for n := 1; lines.Scan(); n++ {
		line := strings.TrimSpace(lines.Text())
		if m := marker.FindStringSubmatch(line); m != nil {
			if _, dup := tables[m[1]]; dup {
				t.Fatalf("line %d: table %s appears twice", n, m[1])
			}
			current, header = m[1], 0
			tables[current] = nil
			continue
		}
		if current == "" {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if header > 0 {
				current = ""
			}
			continue
		}
		header++
		if header <= 2 { // the header and the separator
			continue
		}
		var cells []string
		for _, c := range strings.Split(strings.Trim(line, "|"), "|") {
			cells = append(cells, strings.ReplaceAll(strings.TrimSpace(c), "`", ""))
		}
		tables[current] = append(tables[current], row{line: n, cells: cells})
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return tables
}

// keyRange parses a key: a number in decimal or hexadecimal, or a range "a–b".
func keyRange(key string) (lo, hi int, ok bool) {
	parse := func(s string) (int, bool) {
		v, err := strconv.ParseInt(s, 0, 64)
		return int(v), err == nil
	}
	if a, b, found := strings.Cut(key, "–"); found {
		lo, okA := parse(a)
		hi, okB := parse(b)
		return lo, hi, okA && okB && lo <= hi
	}
	v, ok := parse(key)
	return v, v, ok
}

var statuses = []string{"landed", "reserved", "free"}

// TestRegistryUnique checks every table of REGISTRY.md: keys and names unique, statuses known, and each table
// against the constants of its owning file.
func TestRegistryUnique(t *testing.T) {
	tables := readTables(t)
	want := []string{"capsules", "coverflags", "cpu", "data", "kinds", "labels", "memory", "modules", "neg", "quicpatches", "reasons", "rows"}
	if got := slices.Sorted(func(yield func(string) bool) {
		for name := range tables {
			if !yield(name) {
				return
			}
		}
	}); !slices.Equal(got, want) {
		t.Fatalf("tables %v, want %v", got, want)
	}

	// Keys: numbers and ranges never overlap; other keys are unique strings. Names (second column) are unique.
	for _, name := range []string{"neg", "kinds", "coverflags", "capsules", "quicpatches", "modules", "rows", "labels", "reasons"} {
		numbers, keys, names := map[int]int{}, map[string]int{}, map[string]int{}
		for _, r := range tables[name] {
			if len(r.cells) < 3 {
				t.Fatalf("line %d: too few cells", r.line)
			}
			if !slices.Contains(statuses, r.status()) {
				t.Errorf("line %d: status %q", r.line, r.status())
			}
			if lo, hi, ok := keyRange(r.key()); ok && name != "labels" && name != "reasons" {
				for v := lo; v <= hi; v++ {
					if other, dup := numbers[v]; dup {
						t.Errorf("%s: %d on lines %d and %d", name, v, other, r.line)
					}
					numbers[v] = r.line
				}
			} else {
				if other, dup := keys[r.key()]; dup {
					t.Errorf("%s: %q on lines %d and %d", name, r.key(), other, r.line)
				}
				keys[r.key()] = r.line
			}
			if n := r.cells[1]; n != "—" && name != "labels" && name != "reasons" && name != "quicpatches" {
				if other, dup := names[n]; dup {
					t.Errorf("%s: name %q on lines %d and %d", name, n, other, r.line)
				}
				names[n] = r.line
			}
		}
	}

	t.Run("neg", func(t *testing.T) {
		covered := map[int]bool{}
		for _, r := range tables["neg"] {
			lo, hi, ok := keyRange(r.key())
			if !ok {
				t.Fatalf("line %d: key %q", r.line, r.key())
			}
			for b := lo; b <= hi; b++ {
				covered[b] = true
				name := cuventransport.NegBit(b).String()
				if r.status() == "landed" || r.status() == "reserved" && b != 0 {
					if lo != hi || name != r.cells[1] {
						t.Errorf("line %d: bit %d is %q in features.go", r.line, b, name)
					}
				} else if name != "" {
					t.Errorf("line %d: bit %d is unassigned here but %q in features.go", r.line, b, name)
				}
			}
		}
		for b := 0; b <= int(cuventransport.MaxNegBit); b++ {
			if !covered[b] {
				t.Errorf("bit %d is missing", b)
			}
		}
		if len(covered) != int(cuventransport.MaxNegBit)+1 {
			t.Errorf("the table covers %d bits", len(covered))
		}
	})

	t.Run("kinds", func(t *testing.T) {
		code := map[string]cuventransport.Kind{
			"Data": cuventransport.Data, "Probe": cuventransport.Probe, "ProbeAck": cuventransport.ProbeAck,
			"Cover": cuventransport.Cover, "PQInit": cuventransport.PQInit, "PQAck": cuventransport.PQAck,
			"DataReport": cuventransport.DataReport, "SeqData": cuventransport.SeqData, "Repair": cuventransport.Repair, "Split": cuventransport.Split,
		}
		checkConstants(t, tables["kinds"], func(name string) (int, bool) {
			k, ok := code[name]
			return int(k), ok
		}, len(code))
	})

	t.Run("coverflags", func(t *testing.T) {
		code := map[string]byte{"FlagRequest": cover.FlagRequest, "FlagMachineFragment": cover.FlagMachineFragment}
		checkConstants(t, tables["coverflags"], func(name string) (int, bool) {
			f, ok := code[name]
			return int(f), ok
		}, len(code))
	})

	t.Run("quicpatches", func(t *testing.T) {
		landed := cuvenPatches(t)
		for _, r := range tables["quicpatches"] {
			lo, hi, _ := keyRange(r.key())
			for n := lo; n <= hi; n++ {
				if inCuven := landed[n]; inCuven != (r.status() == "landed") {
					t.Errorf("line %d: patch %d is %s here, in CUVEN.md: %v", r.line, n, r.status(), inCuven)
				}
				delete(landed, n)
			}
		}
		for n := range landed {
			t.Errorf("CUVEN.md has patch %d, which is not registered", n)
		}
	})

	t.Run("modules", func(t *testing.T) {
		reserved := modules.Reserved()
		rows := tables["modules"]
		if len(rows) != len(reserved) {
			t.Fatalf("%d module rows, %d slots in definitions.go", len(rows), len(reserved))
		}
		registered := map[string]modules.Registration{}
		for _, r := range modules.Registered() {
			registered[r.ID] = r
		}
		for i, r := range rows {
			s := reserved[i]
			got := []string{strconv.Itoa(s.Order), s.ID, s.Kind, s.Site, strconv.Itoa(s.CapKiB)}
			if !slices.Equal(r.cells[:5], got) {
				t.Errorf("line %d: %v, definitions.go has %v", r.line, r.cells[:5], got)
			}
			if _, ok := registered[s.ID]; ok != (r.status() == "landed") {
				t.Errorf("line %d: %s is %s here, registered: %v", r.line, s.ID, r.status(), ok)
			}
		}
	})

	t.Run("reasons", func(t *testing.T) {
		codes := refusalCodes(t)
		want := map[string]string{modules.ReasonVerify: "landed", modules.ReasonLocked: "landed", modules.ReasonTransfer: "landed"}
		for _, c := range codes {
			want[c] = "landed"
		}
		for _, r := range tables["reasons"] {
			status, ok := want[r.key()]
			if !ok || status != r.status() {
				t.Errorf("line %d: reason %q (%s); code: %v %q", r.line, r.key(), r.status(), ok, status)
			}
			delete(want, r.key())
		}
		for reason := range want {
			t.Errorf("reason %q is not registered", reason)
		}
	})

	t.Run("rows", func(t *testing.T) {
		var landed, reserved []string
		for _, r := range tables["rows"] {
			switch r.status() {
			case "landed":
				landed = append(landed, r.cells[1])
			case "reserved":
				reserved = append(reserved, r.cells[1])
			}
		}
		if got := modules.FixedComponentIDs(); !slices.Equal(landed, got) {
			t.Errorf("landed rows %v, fixedComponents %v", landed, got)
		}
		if got := modules.ReservedRows(); !slices.Equal(reserved, got) {
			t.Errorf("reserved rows %v, reservedRows %v", reserved, got)
		}
	})

	t.Run("ledgers", func(t *testing.T) {
		sum := func(table string, lines ...string) (total float64, rows map[string]float64) {
			rows = map[string]float64{}
			for _, r := range tables[table] {
				v, err := strconv.ParseFloat(strings.TrimSuffix(r.cells[1], " %"), 64)
				if err != nil {
					t.Fatalf("line %d: allotment %q", r.line, r.cells[1])
				}
				rows[r.key()] = v
			}
			for _, l := range lines {
				v, ok := rows[l]
				if !ok {
					t.Fatalf("%s has no line %q", table, l)
				}
				total += v
			}
			return total, rows
		}
		const epsilon = 1e-9
		if total, rows := sum("memory", "DESIGN12", "DESIGN13", "DESIGN14", "DESIGN15"); total-rows["total steady"] > epsilon || rows["total steady"] > 4.0 || rows["peak"] > 8.0 {
			t.Errorf("memory allotments add up to %g, total %g, peak %g", total, rows["total steady"], rows["peak"])
		}
		if total, rows := sum("cpu", "DESIGN12", "DESIGN13", "DESIGN14", "DESIGN15", "reserve"); total-rows["total"] > epsilon || rows["total"] > 1.8 {
			t.Errorf("CPU allotments add up to %g, total %g", total, rows["total"])
		}
		if _, rows := sum("data"); rows["关闭"] != 0 || rows["平衡"] > 4 || rows["强"] > 12 {
			t.Errorf("data caps %v", rows)
		}
	})
}

// checkConstants checks a table whose landed and reserved rows name constants: each row's key is the constant's value.
func checkConstants(t *testing.T, rows []row, constant func(name string) (int, bool), count int) {
	t.Helper()
	seen := 0
	for _, r := range rows {
		if r.status() == "free" {
			continue
		}
		value, ok := constant(r.cells[1])
		lo, hi, okKey := keyRange(r.key())
		if !ok || !okKey || lo != hi || lo != value {
			t.Errorf("line %d: %s = %s, the code has %d (%v)", r.line, r.cells[1], r.key(), value, ok)
		}
		seen++
	}
	if seen != count {
		t.Errorf("%d rows for %d constants", seen, count)
	}
}

// cuvenPatches returns the numbers of the patch table of the quic-go fork's CUVEN.md.
func cuvenPatches(t *testing.T) map[int]bool {
	t.Helper()
	data, err := os.ReadFile(cuvenFile)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\| (\d+) \|`).FindAllStringSubmatch(string(data), -1) {
		n, _ := strconv.Atoi(m[1])
		if out[n] {
			t.Errorf("CUVEN.md lists patch %d twice", n)
		}
		out[n] = true
	}
	if len(out) == 0 {
		t.Fatal("no patches in CUVEN.md")
	}
	return out
}

// refusalCodes returns the codes of the refusals declared in modules/errors.go (&Error{"code", "text"}).
func refusalCodes(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), errorsFile, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || len(lit.Elts) != 2 {
			return true
		}
		if ident, ok := lit.Type.(*ast.Ident); !ok || ident.Name != "Error" {
			return true
		}
		if code, ok := lit.Elts[0].(*ast.BasicLit); ok && code.Kind == token.STRING {
			value, _ := strconv.Unquote(code.Value)
			codes = append(codes, value)
		}
		return true
	})
	if len(codes) < 10 {
		t.Fatalf("found %d refusal codes in errors.go", len(codes))
	}
	return codes
}

// labelPrefixes are built at run time, so that this file holds no literal the label check would find.
var labelPrefixes = []string{"cuven" + "/", "EXPORTER" + "-Cuven-"}

func isLabel(s string) bool {
	return slices.ContainsFunc(labelPrefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

// sourceLabels returns every string literal with a label prefix in the Go files of core (without vendor and
// third_party) and the Swift files of ios, with the first file that holds it.
func sourceLabels(t *testing.T) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(coreRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "third_party") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		var s scanner.Scanner
		s.Init(fset.AddFile(path, -1, len(src)), src, nil, 0)
		for {
			_, tok, lit := s.Scan()
			if tok == token.EOF {
				break
			}
			if tok != token.STRING {
				continue
			}
			if value, err := strconv.Unquote(lit); err == nil && isLabel(value) {
				if _, seen := found[value]; !seen {
					found[value] = path
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(iosRoot); err != nil {
		t.Fatalf("the Swift sources are not at %s: %v", iosRoot, err)
	}
	swiftString := regexp.MustCompile(`"([^"\\\n]*)"`)
	err = filepath.WalkDir(iosRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".swift") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range swiftString.FindAllStringSubmatch(string(src), -1) {
			if isLabel(m[1]) {
				if _, seen := found[m[1]]; !seen {
					found[m[1]] = path
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// TestLabelsRegistered checks ROADMAP16 §1.4's rule: every "cuven/…" and "EXPORTER-Cuven-…" literal in Go or
// Swift is a registered label, every landed label is in use, and no reserved label is used before its row says so.
func TestLabelsRegistered(t *testing.T) {
	registered := map[string]row{}
	for _, r := range readTables(t)["labels"] {
		if !isLabel(r.key()) {
			t.Errorf("line %d: %q has no label prefix", r.line, r.key())
		}
		registered[r.key()] = r
	}
	found := sourceLabels(t)
	if len(found) < 10 {
		t.Fatalf("found only %d labels in the sources", len(found))
	}
	for label, path := range found {
		r, ok := registered[label]
		switch {
		case !ok:
			t.Errorf("%s: label %q is not in REGISTRY.md", path, label)
		case r.status() != "landed":
			t.Errorf("%s: label %q is used, but REGISTRY.md line %d says %s", path, label, r.line, r.status())
		}
	}
	for label, r := range registered {
		if _, ok := found[label]; r.status() == "landed" && !ok {
			t.Errorf("line %d: landed label %q is not in the sources", r.line, label)
		}
	}
}
