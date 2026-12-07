package crash

import (
	"strings"
	"sync"
	"testing"
)

func TestGuardReportsAndSanitizes(t *testing.T) {
	var got Report
	var wg sync.WaitGroup
	SetHandler(func(r Report) { got = r; wg.Done() })
	t.Cleanup(func() { SetHandler(nil) })
	wg.Add(1)
	Go("test.entry", func() { panic("dial 203.0.113.7:443 via [2001:db8::1]:443 at 0xc000123456") })
	wg.Wait()
	if got.Where != "test.entry" {
		t.Fatalf("where %q", got.Where)
	}
	for _, leak := range []string{"203.0.113.7", "2001:db8", "0xc000123456"} {
		if strings.Contains(got.String(), leak) {
			t.Errorf("report leaks %q: %s", leak, got)
		}
	}
	if !strings.Contains(got.Stack, "TestGuardReportsAndSanitizes") || strings.Contains(got.Stack, "runtime/debug") ||
		strings.Contains(got.Stack, "+0x") {
		t.Errorf("stack:\n%s", got.Stack)
	}
	if len(got.String()) > maxValue+maxStack+64 {
		t.Errorf("report %d bytes", len(got.String()))
	}
}

func TestGuardWithoutHandlerPanicsAgain(t *testing.T) {
	SetHandler(nil)
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("recovered %v, want the original panic", r)
		}
	}()
	func() {
		defer Guard("x")
		panic("boom")
	}()
}
