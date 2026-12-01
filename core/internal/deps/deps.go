//go:build tools

// Package deps keeps the modules of the TCP carrier and of the socket code in
// go.mod and core/vendor. The tools build tag keeps it out of every build;
// go mod tidy and go mod vendor still read its imports.
package deps

import (
	_ "github.com/refraction-networking/utls"
	_ "golang.org/x/net/http2"
	_ "golang.org/x/sys/unix"
)
