package main

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The relay's built-in controller setting is the client's, and "off" or the environment hand it back.
func TestSolomonCCBuiltinMatchesClient(t *testing.T) {
	if solomonCCBuiltin != wg.SolccBuiltin {
		t.Fatalf("relay %q, client %q", solomonCCBuiltin, wg.SolccBuiltin)
	}
	t.Cleanup(func() { solcc.Set(nil) })
	applySolomonCC(solomonCCBuiltin, "")
	if o := solcc.Current(); !o.Drain || o.DrainMax != 2 || !o.Confirm || !o.LTPolice || !o.LTFast || o.LTMax != 0.40 {
		t.Fatalf("built-in: %+v", o)
	}
	applySolomonCC("off", "")
	if o := solcc.Current(); o != (solcc.Options{}) {
		t.Fatalf("off: %+v", o)
	}
}
