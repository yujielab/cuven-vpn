package persona

import (
	_ "embed"
	"sync"
)

// builtinJSON is the built-in persona (version 1 of the `fingerprint`
// module). Its TCP hello is the template Cuven has shipped since stage 8,
// uTLS's HelloChrome_133, so the built-in changes no byte on the TCP carrier.
// Its QUIC part is a placeholder that only passes the grammar: Cuven's QUIC
// carrier keeps quic-go's own handshake until a version compiled from
// captures passes DESIGN14 P2's oracle (QUIC ships all-or-nothing).
//
//go:embed builtin.json
var builtinJSON []byte

var builtin = sync.OnceValues(func() (*Spec, error) { return Parse(builtinJSON) })

// Builtin returns a copy of the built-in persona.
func Builtin() (*Spec, error) {
	s, err := builtin()
	if err != nil {
		return nil, err
	}
	return s.Clone(), nil
}

// BuiltinJSON returns the built-in persona's encoding.
func BuiltinJSON() []byte { return append([]byte(nil), builtinJSON...) }
