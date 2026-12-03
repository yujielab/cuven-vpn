package shield

import (
	"bytes"
	"testing"
)

// lastTwo is a stand-in for the public suffix list: the registrable domain is the last two labels.
func lastTwo(name []byte) int {
	dots := 0
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' {
			if dots++; dots == 2 {
				return i + 1
			}
		}
	}
	if dots == 1 {
		return 0
	}
	return -1
}

// Fictional names under reserved TLDs only: a domain the device reached by its ASCII name, then an IDN with the
// same skeleton on another registrable domain.
func TestPersonalShield(t *testing.T) {
	s, now := testShield(t, Config{Personal: lastTwo})
	if d, _, _ := s.Decide([]byte("www.zvorkelschool.example")); d != Passed {
		t.Fatal("reached name blocked")
	}
	spoof := []byte(ace(t, "zvоrkelschool.example")) // U+043E
	if d, _, c := s.Decide(spoof); d != Blocked || c.Code() != "lookalike" {
		t.Fatalf("look-alike of a reached domain: %v", d)
	}
	other := []byte(ace(t, "zvоrkelschool.test")) // another registrable domain, same skeleton: blocked too
	if d, _, _ := s.Decide(other); d != Blocked {
		t.Fatal("look-alike on another TLD passed")
	}
	if d, _, _ := s.Decide([]byte(ace(t, "bücherhaus.example"))); d != Passed {
		t.Fatal("an unrelated IDN blocked")
	}
	if d, _, _ := s.Decide([]byte("zvorkelschool.example")); d != Passed {
		t.Fatal("the reached domain itself blocked")
	}
	// After 24 h the memory is gone.
	*now += personalMillis + 1
	if d, _, _ := s.Decide(spoof); d != Passed {
		t.Fatal("memory outlived 24 h")
	}
	// 清除 wipes it.
	s.Decide([]byte("www.zvorkelschool.example"))
	s.Apply(Control{Rev: 1, Clear: true})
	if d, _, _ := s.Decide(spoof); d != Passed {
		t.Fatal("清除 kept the memory")
	}
	if bytes.Contains([]byte(s.StatsJSON()), []byte("zvorkel")) {
		t.Fatal("a name in the report")
	}
}

// fill puts synthetic entries (hashes, never names) newer than everything else into every free slot.
func fill(s *Shield, at uint32) {
	for i := range s.mine.entries {
		if s.mine.entries[i].at == 0 {
			s.mine.entries[i] = personalEntry{skeleton: uint32(i) + 1, domain: uint32(i) + 1, at: at}
		}
	}
}

// The memory holds at most 1,024 domains, least recently used out.
func TestPersonalShieldBounded(t *testing.T) {
	s, now := testShield(t, Config{Personal: lastTwo})
	s.Decide([]byte("zvorkelschool.example"))
	*now += 10
	fill(s, *now)
	*now += 10
	s.Decide([]byte("another.example")) // evicts the least recently used: the first domain
	if d, _, _ := s.Decide([]byte(ace(t, "zvоrkelschool.example"))); d != Passed {
		t.Fatal("the least recently used domain was not evicted")
	}
}

func BenchmarkPersonalShield(b *testing.B) {
	s, now := testShield(b, Config{Personal: lastTwo})
	fill(s, *now)
	name := []byte("www.newsite.example")
	b.ReportAllocs()
	for b.Loop() {
		s.Decide(name)
	}
}
