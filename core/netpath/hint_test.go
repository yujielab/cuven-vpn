package netpath

import "testing"

func TestHintKey(t *testing.T) {
	for _, test := range []struct {
		name string
		hint Hint
		want string
	}{
		{"unknown", Hint{}, "0/"},
		{"Wi-Fi without a network", Hint{Available: true, Name: "en0", Index: 4, Type: InterfaceWiFi}, "1/en0"},
		{"Wi-Fi with a network", Hint{Available: true, Name: "en0", Index: 4, Type: InterfaceWiFi, Network: "0123456789abcdef"}, "1/en0/0123456789abcdef"},
		{"cellular with a network", Hint{Name: "pdp_ip0", Type: InterfaceCellular, Network: "fedcba9876543210"}, "2/pdp_ip0/fedcba9876543210"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := test.hint.Key(); got != test.want {
				t.Fatalf("Key() = %q, want %q", got, test.want)
			}
		})
	}
	// Two networks on one interface have different keys, and flags or the
	// index do not change a key.
	home := Hint{Available: true, Name: "en0", Index: 4, Type: InterfaceWiFi, Network: "1111111111111111"}
	office := home
	office.Network = "2222222222222222"
	if home.Key() == office.Key() {
		t.Fatalf("two networks share the key %q", home.Key())
	}
	moved := home
	moved.Index, moved.Flags = 5, FlagExpensive
	if moved.Key() != home.Key() {
		t.Fatalf("Key() = %q after an index or flag change, want %q", moved.Key(), home.Key())
	}
}

func TestSameInterfaceIgnoresNetwork(t *testing.T) {
	home := Hint{Available: true, Name: "en0", Index: 4, Type: InterfaceWiFi, Network: "1111111111111111"}
	office := home
	office.Network = "2222222222222222"
	if !home.SameInterface(office) {
		t.Fatal("another network on the same interface counts as another interface")
	}
	unknown := home
	unknown.Network = ""
	if !home.SameInterface(unknown) {
		t.Fatal("a cleared network counts as another interface")
	}
	if home.SameInterface(Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: InterfaceCellular, Network: home.Network}) {
		t.Fatal("another interface with the same network counts as the same interface")
	}
}
