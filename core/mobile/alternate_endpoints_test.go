package mobile

import (
	"reflect"
	"testing"
)

func TestSplitAlternateEndpoints(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"198.51.100.7:443", []string{"198.51.100.7:443"}},
		{"198.51.100.7:443,198.51.100.8:443", []string{"198.51.100.7:443", "198.51.100.8:443"}},
		{"198.51.100.7:443\n[2001:db8::2]:443", []string{"198.51.100.7:443", "[2001:db8::2]:443"}},
		{"  198.51.100.7:443 \n\n ", []string{"198.51.100.7:443"}},
	}
	for _, c := range cases {
		got := splitAlternateEndpoints(c.in)
		if len(c.want) == 0 {
			if len(got) != 0 {
				t.Errorf("split(%q) = %v, want empty", c.in, got)
			}
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("split(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestSetAlternateEndpointsState(t *testing.T) {
	e := NewEngine()
	if got := e.alternateEndpointList(); got != "" {
		t.Fatalf("new engine alternates = %q, want empty", got)
	}
	if err := e.SetAlternateEndpoints("198.51.100.7:443"); err != nil {
		t.Fatalf("SetAlternateEndpoints: %v", err)
	}
	if got := e.alternateEndpointList(); got != "198.51.100.7:443" {
		t.Fatalf("alternates = %q, want the set value", got)
	}
}
