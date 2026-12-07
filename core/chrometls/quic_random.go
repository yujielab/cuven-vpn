package chrometls

import (
	"reflect"
	"unsafe"

	utls "github.com/refraction-networking/utls"
)

// uquicConnOK reports whether utls.UQUICConn starts with its *UConn (the field conn), as in the vendored uTLS: only
// then does uquicConn reach it. Checked once, so a uTLS update that moves the field refuses the Mirage token on QUIC
// (the handshake fails closed) instead of reading the wrong memory.
var uquicConnOK = func() bool {
	t := reflect.TypeFor[utls.UQUICConn]()
	if t.NumField() == 0 {
		return false
	}
	f := t.Field(0)
	return f.Name == "conn" && f.Offset == 0 && f.Type == reflect.TypeFor[*utls.UConn]()
}()

// uquicConn returns the UConn inside q, or nil when the layout is not the checked one. uTLS does not export it, and
// the Mirage token must be written into the QUIC ClientHello the same way as on TCP (applyClientRandom).
func uquicConn(q *utls.UQUICConn) *utls.UConn {
	if q == nil || !uquicConnOK {
		return nil
	}
	return *(**utls.UConn)(unsafe.Pointer(q))
}
