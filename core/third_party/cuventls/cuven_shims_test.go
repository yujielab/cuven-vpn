package cuventls

import "encoding/binary"

func (byteorderPackage) BEUint16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

// Cuven: what the dropped fips140_test.go and bogo_shim_test.go defined.
var testConfigFIPS140 *Config

func isFIPSVersion(v uint16) bool { return v == VersionTLS12 || v == VersionTLS13 }

func bogoShim() { panic("cuventls: the BoGo shim is not built (CUVEN.md)") }
