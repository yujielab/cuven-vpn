// Package rome is the wire format of Cuven Rome version 1 (docs/protocol/ROME-v1.md): the provisioning link,
// both authorization types, server tickets, the session's capsules and the request header fields. It is shared by the
// server (core/cuventransport) and by clients, and holds no connection state of its own beyond what its types say:
// no clock, socket, timer or storage.
package rome

import (
	"crypto/ed25519"
	"errors"
)

// Version is the protocol version this package implements.
const Version = 1

// Labels (core/REGISTRY.md, labels table). A label is never reused for another purpose.
const (
	// ExporterAuthorization is the TLS exporter label of a type 1 authorization.
	ExporterAuthorization = "EXPORTER-Cuven-Rome-Authorization"
	// ExporterTicket is the TLS exporter label of a type 2 authorization sent after the handshake.
	ExporterTicket = "EXPORTER-Cuven-Rome-Ticket"

	labelContext       = "cuven/rome/1"
	labelAuthorization = "cuven/rome/authorization/v1"
	labelTicketAuth    = "cuven/rome/ticket-auth/v1"
	labelTicket        = "cuven/rome/ticket/v1"
)

// Sizes.
const (
	KeyIDSize        = 16
	SeedSize         = ed25519.SeedSize
	PublicKeySize    = ed25519.PublicKeySize
	SignatureSize    = ed25519.SignatureSize
	TicketSecretSize = 32
	TagSize          = 32
	exporterSize     = 32
)

// MaxFlowID is the largest flow ID a client may use; larger values are reserved (spec §6.1, §7.2).
const MaxFlowID = 1<<32 - 1

// The experiment udpfec's envelopes (SettingUDPFEC) travel as HTTP Datagrams on flow ID 0, which is never a flow
// (§6.1: flow IDs start at 1), so they cost 2 bytes rather than §9.3's 8-byte IDs above MaxFlowID:
//
//	0 (varint) ‖ kind (1 byte: FECKindData or FECKindRepair) ‖ envelope
//
// A data envelope is a numbered UDP payload (sequence number, optional loss report and NACK, then an HTTP Datagram
// payload as §7.2 has it); a repair is internal/fec's, over earlier ones. They are sent only to a peer that took FEC
// up; a receiver that did not drops them as an unknown flow (§7.2).
const (
	FECFlowID     = 0
	FECKindData   = 0
	FECKindRepair = 1
	// FECEnvelopeHeader is the flow ID and kind ahead of an envelope.
	FECEnvelopeHeader = 2
)

// Header field names (spec §12). HTTP/2 and HTTP/3 field names are lowercase on the wire; net/http canonicalizes
// them, so servers and clients compare them case-insensitively.
const (
	HeaderFlow    = "rome-flow"
	HeaderPad     = "rome-pad"
	HeaderResumed = "rome-resumed"
	HeaderResume  = "rome-resume"
	HeaderSession = "rome-session"
)

// ProxyName is the proxy name in Proxy-Status fields (RFC 9209).
const ProxyName = "rome"

// ErrInvalid is wrapped by every error that reports malformed input.
var ErrInvalid = errors.New("rome: invalid")

// KeyID identifies a user's key.
type KeyID [KeyIDSize]byte
