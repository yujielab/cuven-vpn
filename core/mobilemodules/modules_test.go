package mobilemodules

import (
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/mobile"
)

// The binding reaches the same process registry as package mobile; the JSON contracts themselves are tested there.
func TestDelegatesToTheProcessRegistry(t *testing.T) {
	if got, want := SourceDefault(), mobile.ModulesSourceDefault(); got != want || !strings.HasPrefix(got, "https://") {
		t.Fatalf("SourceDefault() = %q, mobile has %q", got, want)
	}
	if err := Init(""); err == nil {
		t.Fatal("Init accepted an empty directory")
	}
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := List(), mobile.ModulesList(); got != want || !strings.Contains(got, `"id":"shaper"`) {
		t.Fatalf("List() = %s, mobile has %s", got, want)
	}
	if got := History(); got != mobile.ModulesHistory() {
		t.Fatalf("History() = %s, mobile has %s", got, mobile.ModulesHistory())
	}
	out, err := Evaluate("shaper", 1)
	if err != nil || !strings.Contains(out, `"v1 · 使用中"`) {
		t.Fatalf("Evaluate(shaper, 1) = %s, %v", out, err)
	}
	// Nothing was checked yet, so a package cannot be staged.
	if err := Stage("throttle", 2, []byte("{}")); err == nil {
		t.Fatal("Stage accepted a package without an accepted index")
	}
	if _, err := CheckIndex([]byte("{}"), nil); err == nil {
		t.Fatal("CheckIndex accepted an unsigned index")
	}
	if err := Activate("throttle", 2); err == nil {
		t.Fatal("Activate accepted a version that was never staged")
	}
	if err := Rollback("throttle"); err != nil {
		t.Fatalf("Rollback on the built-in version: %v", err)
	}
	blob, err := ExportForExtension()
	if err != nil || len(blob) == 0 {
		t.Fatalf("ExportForExtension() = %d bytes, %v", len(blob), err)
	}
	if err := mobile.ModulesImport(blob); err != nil {
		t.Fatalf("the extension refused the app's export: %v", err)
	}
}
