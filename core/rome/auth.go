package rome

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Authorization types (spec §5.2).
const (
	AuthKey    = 1 // Ed25519 over the TLS exporter
	AuthTicket = 2 // A single-use server ticket
	authToken  = 3 // Reserved: unlinkable tokens
)

// FlagEarly marks a type 2 authorization sent as 0-RTT data.
const FlagEarly = 0x01

// MaxTicketSize bounds a ticket inside an authorization.
const MaxTicketSize = 512

// Exporter is a TLS exporter, such as tls.ConnectionState.ExportKeyingMaterial.
type Exporter func(label string, context []byte, length int) ([]byte, error)

var errAuthorization = fmt.Errorf("%w authorization", ErrInvalid)

// Authorization is a decoded authorization value.
type Authorization struct {
	Type byte
	// Type 1.
	KeyID     KeyID
	Signature [SignatureSize]byte
	// Type 2.
	Flags  byte
	Ticket []byte
	Tag    [TagSize]byte
}

// Early reports whether a type 2 authorization claims to be 0-RTT data.
func (a *Authorization) Early() bool { return a.Type == AuthTicket && a.Flags&FlagEarly != 0 }

// String returns the header value: "Bearer " and the unpadded base64url encoding.
func (a *Authorization) String() string {
	var raw []byte
	switch a.Type {
	case AuthKey:
		raw = make([]byte, 0, 1+KeyIDSize+SignatureSize)
		raw = append(append(append(raw, AuthKey), a.KeyID[:]...), a.Signature[:]...)
	case AuthTicket:
		raw = make([]byte, 0, 4+len(a.Ticket)+TagSize)
		raw = append(raw, AuthTicket, a.Flags)
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(a.Ticket)))
		raw = append(append(raw, a.Ticket...), a.Tag[:]...)
	default:
		return ""
	}
	return "Bearer " + base64.RawURLEncoding.EncodeToString(raw)
}

// ParseAuthorization decodes a header value of type 1 or 2.
func ParseAuthorization(value string) (Authorization, error) {
	var a Authorization
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok || len(token) > base64.RawURLEncoding.EncodedLen(4+MaxTicketSize+TagSize) {
		return a, errAuthorization
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) == 0 {
		return a, errAuthorization
	}
	a.Type = raw[0]
	switch a.Type {
	case AuthKey:
		if len(raw) != 1+KeyIDSize+SignatureSize {
			return Authorization{}, errAuthorization
		}
		copy(a.KeyID[:], raw[1:])
		copy(a.Signature[:], raw[1+KeyIDSize:])
	case AuthTicket:
		if len(raw) < 4+TagSize {
			return Authorization{}, errAuthorization
		}
		a.Flags = raw[1]
		n := int(binary.BigEndian.Uint16(raw[2:]))
		if a.Flags&^FlagEarly != 0 || n == 0 || n > MaxTicketSize || len(raw) != 4+n+TagSize {
			return Authorization{}, errAuthorization
		}
		a.Ticket = raw[4 : 4+n]
		copy(a.Tag[:], raw[4+n:])
	default:
		return Authorization{}, errAuthorization
	}
	return a, nil
}

// keyMessage returns M1 of spec §5.2 for a key ID, the connection's exporter and the TLS server name the client
// sent (lowercase; empty without SNI).
func keyMessage(export Exporter, id KeyID, serverName string) ([]byte, error) {
	if len(serverName) > 0xffff {
		return nil, errAuthorization
	}
	context := append([]byte(labelContext), id[:]...)
	e1, err := export(ExporterAuthorization, context, exporterSize)
	if err != nil {
		return nil, err
	}
	if len(e1) != exporterSize {
		return nil, errors.New("rome: the TLS exporter returned the wrong length")
	}
	m := make([]byte, 0, len(labelAuthorization)+1+exporterSize+2+len(serverName))
	m = append(append(append(m, labelAuthorization...), 0), e1...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(serverName)))
	return append(m, serverName...), nil
}

// KeyAuthorization returns the type 1 authorization of a user's key for a connection and its TLS server name.
func KeyAuthorization(key ed25519.PrivateKey, id KeyID, export Exporter, serverName string) (Authorization, error) {
	m, err := keyMessage(export, id, serverName)
	if err != nil {
		return Authorization{}, err
	}
	a := Authorization{Type: AuthKey, KeyID: id}
	copy(a.Signature[:], ed25519.Sign(key, m))
	return a, nil
}

// VerifyKey checks a type 1 authorization against a user's public key.
func VerifyKey(a *Authorization, public ed25519.PublicKey, export Exporter, serverName string) bool {
	if a.Type != AuthKey || len(public) != PublicKeySize {
		return false
	}
	m, err := keyMessage(export, a.KeyID, serverName)
	if err != nil {
		return false
	}
	return ed25519.Verify(public, m, a.Signature[:])
}

// ticketTag returns the tag of spec §5.2 type 2; export is used only when the authorization is not early.
func ticketTag(secret []byte, flags byte, export Exporter, serverName string) ([]byte, error) {
	if len(secret) != TicketSecretSize || len(serverName) > 0xffff {
		return nil, errAuthorization
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(labelTicketAuth))
	mac.Write([]byte{0, flags})
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(serverName)))
	mac.Write(length[:])
	mac.Write([]byte(serverName))
	if flags&FlagEarly == 0 {
		e2, err := export(ExporterTicket, []byte(labelContext), exporterSize)
		if err != nil {
			return nil, err
		}
		if len(e2) != exporterSize {
			return nil, errors.New("rome: the TLS exporter returned the wrong length")
		}
		mac.Write(e2)
	}
	return mac.Sum(nil), nil
}

// TicketAuthorization returns the type 2 authorization of a ticket. With early set it is for 0-RTT data and export
// may be nil.
func TicketAuthorization(ticket, secret []byte, early bool, export Exporter, serverName string) (Authorization, error) {
	if len(ticket) == 0 || len(ticket) > MaxTicketSize {
		return Authorization{}, errAuthorization
	}
	a := Authorization{Type: AuthTicket, Ticket: append([]byte(nil), ticket...)}
	if early {
		a.Flags = FlagEarly
	}
	tag, err := ticketTag(secret, a.Flags, export, serverName)
	if err != nil {
		return Authorization{}, err
	}
	copy(a.Tag[:], tag)
	return a, nil
}

// VerifyTicketTag checks a type 2 authorization's tag with the ticket's secret. The caller has opened the ticket
// (TicketSealer.Open) and checks single use (UsedTickets).
func VerifyTicketTag(a *Authorization, secret []byte, export Exporter, serverName string) bool {
	if a.Type != AuthTicket {
		return false
	}
	tag, err := ticketTag(secret, a.Flags, export, serverName)
	return err == nil && hmac.Equal(tag, a.Tag[:])
}
