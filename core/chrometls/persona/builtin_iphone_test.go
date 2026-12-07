package persona

import "testing"

// The iPhone persona passes the grammar and keeps its name.
func TestBuiltinIOSValid(t *testing.T) {
	s, err := BuiltinIOS()
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "safari-ios" {
		t.Fatalf("name %q", s.Name)
	}
}
