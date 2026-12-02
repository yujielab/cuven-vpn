package cuventls

// Cuven: stand-ins for the standard library internals crypto/tls uses, which a
// copy outside GOROOT cannot import (CUVEN.md). Each keeps the default, most
// secure behaviour of Go 1.26's crypto/tls:
//   - GODEBUG settings always read as unset;
//   - FIPS 140-3 mode is never required;
//   - BoringCrypto is never enabled;
//   - internal/byteorder is encoding/binary.

import (
	"crypto/cipher"
	"crypto/x509"
	"encoding/binary"
	"errors"
)

type godebugSetting struct{ name string }

// Value is always "", the default of every setting.
func (*godebugSetting) Value() string { return "" }

// IncNonDefault never runs for an unset setting.
func (*godebugSetting) IncNonDefault() {}

type godebugPackage struct{}

func (godebugPackage) New(name string) *godebugSetting { return &godebugSetting{name: name} }

var godebug godebugPackage

type fips140tlsPackage struct{}

func (fips140tlsPackage) Required() bool { return false }

var fips140tls fips140tlsPackage

type boringPackage struct{ Enabled bool }

func (boringPackage) Unreachable() {}

var boring boringPackage

type byteorderPackage struct{}

func (byteorderPackage) LEUint32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

var byteorder byteorderPackage

func (boringPackage) NewGCMTLS(cipher.Block) (cipher.AEAD, error)   { return nil, errBoring }
func (boringPackage) NewGCMTLS13(cipher.Block) (cipher.AEAD, error) { return nil, errBoring }

var errBoring = errors.New("cuventls: BoringCrypto is not available")

// The FIPS 140-3 allow-lists are consulted only when FIPS mode is required,
// which it never is here.
var (
	allowedCipherSuitesFIPS        []uint16
	allowedCipherSuitesTLS13FIPS   []uint16
	allowedSupportedVersionsFIPS   []uint16
	allowedCurvePreferencesFIPS    []CurveID
	allowedSignatureAlgorithmsFIPS []SignatureScheme
)

func isCertificateAllowedFIPS(*x509.Certificate) bool { return false }
