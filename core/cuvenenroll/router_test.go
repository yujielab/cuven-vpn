package cuvenenroll

import (
	"bytes"
	"testing"
)

func codeKey(n int) []byte {
	key := bytes.Repeat([]byte{0x33}, 32)
	key[0] = byte(n)
	return key
}

func TestRouterCodeLimits(t *testing.T) {
	keys := make([][]byte, MaxCodes+1)
	for i := range keys {
		keys[i] = codeKey(i)
	}
	router, err := NewRouter(keys[:MaxCodes], RouterOptions{})
	if err != nil || router.Len() != MaxCodes {
		t.Fatalf("64 codes: %v", err)
	}
	empty, err := NewRouter(nil, RouterOptions{})
	if err != nil || empty.Len() != 0 {
		t.Fatalf("no code: %v", err)
	}
	for name, bad := range map[string][][]byte{
		"65 codes":  keys,
		"duplicate": {codeKey(1), codeKey(1)},
		"short":     {codeKey(1)[:31]},
		"zero":      {make([]byte, 32)},
	} {
		if _, err := NewRouter(bad, RouterOptions{}); err == nil {
			t.Errorf("NewRouter %s: accepted", name)
		}
		if err := router.Replace(bad); err == nil {
			t.Errorf("Replace %s: accepted", name)
		}
	}
	if router.Len() != MaxCodes {
		t.Fatal("a failed Replace changed the codes")
	}
	if err := router.Replace(keys[:2]); err != nil || router.Len() != 2 {
		t.Fatalf("Replace: %v", err)
	}
}
