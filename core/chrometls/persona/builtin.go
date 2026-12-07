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

// builtinIOSJSON is the iPhone persona (DESIGN19 FP-3 / §2.3): the TCP hello
// in Safari on iOS's extension and cipher order, no shuffle, without the
// Chrome-only extensions (session_ticket, application_settings, ECH GREASE),
// and Safari's HTTP/2 SETTINGS and pseudo-header order. Values outside the
// grammar (legacy CBC and 3DES suites, secp521r1, SHA-1 signatures, TLS 1.0
// and 1.1 in supported_versions) are left out, so it is closer to Safari, not
// byte-identical; unverified against a capture (FP-0).
//
//go:embed builtin_iphone.json
var builtinIOSJSON []byte

var builtinIOS = sync.OnceValues(func() (*Spec, error) { return Parse(builtinIOSJSON) })

// BuiltinIOS returns a copy of the built-in iPhone persona.
func BuiltinIOS() (*Spec, error) {
	s, err := builtinIOS()
	if err != nil {
		return nil, err
	}
	return s.Clone(), nil
}

// BuiltinIOSJSON returns the built-in iPhone persona's encoding.
func BuiltinIOSJSON() []byte { return append([]byte(nil), builtinIOSJSON...) }
