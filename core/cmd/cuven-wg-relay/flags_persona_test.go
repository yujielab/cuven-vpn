package main

import (
	"io"
	"testing"
)

func TestServerPersonaFlag(t *testing.T) {
	for _, test := range []struct {
		args []string
		off  bool
	}{
		{nil, false},
		{[]string{"-server-persona"}, false},
		{[]string{"-server-persona=false"}, true},
		{[]string{"-server-persona=true"}, false},
	} {
		opts, err := parseFlags(append([]string{"-https3", "-tls-cert", "c.pem", "-tls-key", "k.pem", "-key-file", "keys"}, test.args...), io.Discard)
		if err != nil {
			t.Fatalf("%v: %v", test.args, err)
		}
		if opts.persona.off != test.off {
			t.Errorf("%v: off = %v, want %v", test.args, opts.persona.off, test.off)
		}
	}
	if _, err := parseFlags([]string{"-https3", "-tls-cert", "c.pem", "-tls-key", "k.pem", "-key-file", "keys", "-server-persona=maybe"}, io.Discard); err == nil {
		t.Error("-server-persona=maybe accepted")
	}
}
