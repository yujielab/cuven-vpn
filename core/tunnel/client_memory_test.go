package tunnel

import (
	"runtime"
	"testing"
)

// TestClientMemory is part of DESIGN13 §3.4 oracle (e): the idle client stack (a gVisor stack with one NIC, no
// connection). Each connection adds at most its two 16 KiB buffers.
func TestClientMemory(t *testing.T) {
	live := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc + m.StackInuse
	}
	before := live()
	c, err := NewClient(ClientOptions{Local4: testLocal4, Local6: testLocal6, Output: func([][]byte) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	used := int64(live()) - int64(before)
	t.Logf("client stack: %d KiB idle", used>>10)
	if used > 384<<10 {
		t.Fatalf("client stack uses %d KiB idle, budget share 384 KiB", used>>10)
	}
}
