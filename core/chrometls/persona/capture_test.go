package persona

import (
	"os"
	"testing"
)

func TestChromiumPersonaIsValid(t *testing.T) {
	data, err := os.ReadFile("testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatal(err)
	}
}
