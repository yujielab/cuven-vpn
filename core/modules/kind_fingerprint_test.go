package modules

import (
	"os"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

func TestFingerprintBuiltinPassesItsCases(t *testing.T) {
	def := fingerprintDefinition()
	payload, err := def.builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range def.cases {
		if err := def.checkCase(c); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if r := def.run(payload, c); !r.Pass {
			t.Fatalf("%s: %s", c.Name, r.Output)
		}
	}
}

func TestFingerprintLoad(t *testing.T) {
	if _, err := loadFingerprint(map[string][]byte{fingerprintFile: persona.BuiltinJSON()}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "{}", `{"grammar":1,"name":"x"}`} {
		if _, err := loadFingerprint(map[string][]byte{fingerprintFile: []byte(bad)}); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if checkFingerprintCase(Case{Expect: "other"}) == nil || checkFingerprintCase(Case{Expect: expectExporter, Window: &WindowCase{}}) == nil {
		t.Fatal("bad case accepted")
	}
}

// TestStoredLeafCaseResumes checks that the stored-leaf case really resumes:
// with server a's pin, server b accepts a's stored session.
func TestStoredLeafCaseResumes(t *testing.T) {
	p, _ := persona.Builtin()
	key := randomTicketKey()
	a, err := newLoopbackServer(key)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	b, err := newLoopbackServer(key)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	cache := utls.NewLRUClientSessionCache(4)
	c, err := a.dial(p, a.pin, cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := readExporter(c); err != nil {
		t.Fatal(err)
	}
	c.Close()
	stored, ok := cache.Get(a.listener.Addr().String())
	if !ok {
		t.Fatal("no session stored")
	}
	cache.Put(b.listener.Addr().String(), stored)
	c, err = b.dial(p, a.pin, cache)
	if err != nil {
		t.Fatalf("resumption with the stored leaf's pin: %v", err)
	}
	defer c.Close()
	if !c.ConnectionState().DidResume {
		t.Fatal("did not resume")
	}
}

// TestFingerprintChromiumPersonaPassesItsCases runs the required loopback
// cases with the capture-derived persona (uTLS engine).
func TestFingerprintChromiumPersonaPassesItsCases(t *testing.T) {
	data, err := os.ReadFile("../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := loadFingerprint(map[string][]byte{fingerprintFile: data})
	if err != nil {
		t.Fatal(err)
	}
	def := fingerprintDefinition()
	for _, c := range def.cases {
		if r := def.run(payload, c); !r.Pass {
			t.Fatalf("%s: %s", c.Name, r.Output)
		}
	}
}
