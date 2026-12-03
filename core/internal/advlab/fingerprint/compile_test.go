//go:build advlab

package fingerprint

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

// The committed chromium-158-loopback persona is what the compiler makes of
// the committed captures (a fixed point), and the residuals are listed.
func TestCompileQUICFixedPoint(t *testing.T) {
	data, err := os.ReadFile("../../../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	compiled, notes, err := CompileQUIC(p, loadChromium(t))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(compiled)
	b, _ := json.Marshal(p)
	if string(a) != string(b) {
		t.Fatalf("not a fixed point:\n%s\n%s", a, b)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "SCID") {
		t.Fatalf("the SCID residual is not listed: %s", joined)
	}
	// A persona with other windows is told so.
	p.Transport.Windows.InitialMaxData -= 1 << 20
	if _, notes, _ := CompileQUIC(p, loadChromium(t)); !strings.Contains(strings.Join(notes, "\n"), "0x4: persona") {
		t.Fatalf("window difference not listed: %v", notes)
	}
}

// An invalid persona is refused before anything is compiled into it.
func TestCompileQUICRefusesInvalidInput(t *testing.T) {
	data, err := os.ReadFile("../../../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	p.Transport.Windows.InitialMaxData = 1 << 10
	if _, _, err := CompileQUIC(p, loadChromium(t)); err == nil {
		t.Fatal("an invalid persona was compiled")
	}
}
