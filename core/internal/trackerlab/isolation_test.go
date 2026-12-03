package trackerlab

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestLabNeverLinked is the CI proof of DESIGN13 §3.2: for the host and for iOS (the gomobile target), with or
// without the trackerlab tag, no package the app, the tunnel extension or the relay links depends on the Lab; without the tag
// the Lab compiles to this documentation only.
func TestLabNeverLinked(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	// What ships: the gomobile bindings (app and extension) and the relay server.
	bound := []string{"./mobile", "./mobileenroll", "./mobileexempt", "./mobilespeed", "./mobilemodules", "./cmd/cuven-wg-relay"}
	// The host build and the real one (gomobile bind -target=ios: GOOS=ios, cgo on), with and without the tag.
	type build struct{ tags, goos string }
	for _, b := range []build{{"", ""}, {"trackerlab", ""}, {"", "ios"}, {"trackerlab", "ios"}} {
		tags := b.tags + "/" + b.goos
		args := append([]string{"list", "-deps", "-tags", b.tags}, bound...)
		cmd := exec.Command("go", args...)
		cmd.Dir = "../.."
		if b.goos != "" {
			cmd.Env = append(os.Environ(), "GOOS="+b.goos, "GOARCH=arm64", "CGO_ENABLED=1")
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "/internal/trackerlab") || strings.Contains(string(out), "cuven-tracker") || strings.Contains(string(out), "cuven-cname-crawl") {
			t.Fatalf("tags %q: a bound package depends on the Tracker Lab", tags)
		}
		if len(strings.Split(string(out), "\n")) < 50 {
			t.Fatalf("tags %q: implausibly short dependency list", tags)
		}
	}
	// Who imports the Lab at all: only its own commands.
	cmd := exec.Command("go", "list", "-tags", "trackerlab", "-f", `{{.ImportPath}} {{join .Imports " "}}`, "./...")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		path, imports, _ := strings.Cut(line, " ")
		labCommand := strings.Contains(path, "/cmd/cuven-tracker-") || strings.HasSuffix(path, "/cmd/cuven-cname-crawl")
		if strings.Contains(imports, "/internal/trackerlab") && !labCommand {
			t.Errorf("%s imports the Tracker Lab", path)
		}
	}
}
