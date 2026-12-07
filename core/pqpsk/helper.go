package pqpsk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"time"
)

// The relay reaches the root helper over the enrollment helper's socket with one line each way:
//
//	{"pq":"<hex request body>","ekm":"<hex 32 bytes>"}
//	{"ok":true,"ct":"<hex ciphertext, rotations only>"} or {"ok":false,"error":"<code>"}
//
// An older helper answers the first line as a malformed enrollment request, which the relay reports as
// unavailable, so a client with the switch on fails closed.

// HelperFramePrefix starts every PQ request line, so the helper tells it from an enrollment request.
const HelperFramePrefix = `{"pq":"`

// RevertAllLine asks the helper to restore every peer's configured pre-shared key: the relay sends it at startup
// when it does not serve rotations, so keys rotated under an earlier configuration never lock a device out. It is
// idempotent and only ever restores configured keys.
const RevertAllLine = `{"pq-revert-all":true}` + "\n"

// PeerScrubLine asks the helper to clear the handshake time and transfer counters of every WireGuard peer without
// a live session (DESIGN19 PRIV-2): the relay sends it periodically when started with -peer-scrub.
const PeerScrubLine = `{"peer-scrub":true}` + "\n"

// maxFrame bounds a line, "\n" included, as the enrollment helper does.
const maxFrame = 4096

type requestFrame struct {
	PQ  string `json:"pq"`
	EKM string `json:"ekm"`
}

// ResponseFrame is the helper's answer.
type ResponseFrame struct {
	OK    bool   `json:"ok"`
	CT    string `json:"ct,omitempty"`
	Error string `json:"error,omitempty"`
}

// EncodeHelperRequest returns the request line.
func EncodeHelperRequest(body, ekm []byte) ([]byte, error) {
	line, err := json.Marshal(requestFrame{PQ: hex.EncodeToString(body), EKM: hex.EncodeToString(ekm)})
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// DecodeHelperRequest parses a request line.
func DecodeHelperRequest(line []byte) (Request, []byte, error) {
	var frame requestFrame
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if len(line) > maxFrame || !bytes.HasPrefix(line, []byte(HelperFramePrefix)) || decoder.Decode(&frame) != nil {
		return Request{}, nil, errFormat
	}
	body, err1 := hex.DecodeString(frame.PQ)
	ekm, err2 := hex.DecodeString(frame.EKM)
	if err1 != nil || err2 != nil || len(ekm) != EKMSize {
		return Request{}, nil, errFormat
	}
	req, err := ParseRequest(body)
	return req, ekm, err
}

// EncodeHelperResponse returns the answer line.
func EncodeHelperResponse(ct []byte, refused string) []byte {
	frame := ResponseFrame{OK: refused == "", Error: refused}
	if refused == "" && ct != nil {
		frame.CT = hex.EncodeToString(ct)
	}
	line, _ := json.Marshal(frame)
	return append(line, '\n')
}

// ErrUnavailable means the helper could not be reached or did not understand the request.
var ErrUnavailable = errors.New("pqpsk: the rotation helper is unavailable")

// Refusal is a helper's refusal code.
type Refusal string

func (r Refusal) Error() string { return "pqpsk: rotation refused: " + string(r) }

// Helper runs one request at the root helper.
type Helper interface {
	PQ(ctx context.Context, body, ekm []byte) (ct []byte, err error)
}

// UnixHelper reaches the helper's Unix socket.
type UnixHelper struct {
	Path    string
	Timeout time.Duration
}

// PQ sends one request and reads the answer.
func (h UnixHelper) PQ(ctx context.Context, body, ekm []byte) ([]byte, error) {
	line, err := EncodeHelperRequest(body, ekm)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", h.Path)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(line); err != nil {
		return nil, ErrUnavailable
	}
	answer, err := bufio.NewReaderSize(conn, maxFrame).ReadSlice('\n')
	if err != nil {
		return nil, ErrUnavailable
	}
	return ParseHelperResponse(answer)
}

// RevertAll sends RevertAllLine and waits for the answer.
func (h UnixHelper) RevertAll(ctx context.Context) error { return h.sendLine(ctx, RevertAllLine) }

// PeerScrub sends PeerScrubLine and waits for the answer.
func (h UnixHelper) PeerScrub(ctx context.Context) error { return h.sendLine(ctx, PeerScrubLine) }

// sendLine sends one fixed request line and reads the answer.
func (h UnixHelper) sendLine(ctx context.Context, line string) error {
	ctx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", h.Path)
	if err != nil {
		return ErrUnavailable
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte(line)); err != nil {
		return ErrUnavailable
	}
	answer, err := bufio.NewReaderSize(conn, maxFrame).ReadSlice('\n')
	if err != nil {
		return ErrUnavailable
	}
	_, err = ParseHelperResponse(answer)
	return err
}

// ParseHelperResponse reads an answer line. An answer it cannot read, such as an older helper's enrollment
// refusal, is ErrUnavailable.
func ParseHelperResponse(line []byte) ([]byte, error) {
	var frame ResponseFrame
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&frame) != nil {
		return nil, ErrUnavailable
	}
	if !frame.OK {
		if frame.Error == "" {
			return nil, ErrUnavailable
		}
		return nil, Refusal(frame.Error)
	}
	if frame.CT == "" {
		return nil, nil
	}
	ct, err := hex.DecodeString(frame.CT)
	if err != nil || len(ct) != CTSize {
		return nil, ErrUnavailable
	}
	return ct, nil
}
