package cuvenenroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"time"
)

// maxHelperFrame bounds one line between the relay and the helper, "\n"
// included.
const maxHelperFrame = 4096

// defaultHelperTimeout applies when UnixHelper.Timeout is zero.
const defaultHelperTimeout = 3 * time.Second

// helperCodes are the error codes a helper may answer with.
var helperCodes = []ErrorCode{
	ErrBadRequest, ErrBadProof, ErrDeviceRevoked, ErrConflict, ErrFull,
	ErrPoolFull, ErrExpired, ErrClosed, ErrBusy, ErrServerError,
}

var errHelper = errors.New("device enrollment: the helper did not answer")

// HelperRequest is the relay's request to the root helper to register a device.
type HelperRequest struct {
	KID   [8]byte
	X     []byte // 32
	DK    []byte // 32, canonical
	Model string // "" or one of Models
	Proof string // 43
}

// HelperResponse is the helper's answer.
type HelperResponse struct {
	OK     bool
	New    bool
	Sealed string    // when OK
	Error  ErrorCode // when !OK: bad_request|bad_proof|device_revoked|conflict|full|pool_full|expired|closed|busy|server_error
}

type helperRequestJSON struct {
	V     int    `json:"v"`
	Op    string `json:"op"`
	KID   string `json:"kid"`
	X     string `json:"x"`
	DK    string `json:"dk"`
	M     string `json:"m,omitempty"`
	Proof string `json:"proof"`
}

type helperSuccessJSON struct {
	V      int    `json:"v"`
	OK     bool   `json:"ok"`
	New    bool   `json:"new"`
	Sealed string `json:"sealed"`
}

type helperFailureJSON struct {
	V     int    `json:"v"`
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// EncodeHelperRequest validates req and returns its frame: one line, "\n"-terminated.
func EncodeHelperRequest(req HelperRequest) ([]byte, error) {
	if len(req.X) != keySize || !validDeviceKey(req.DK) || !validModel(req.Model) {
		return nil, errMalformed
	}
	if _, ok := decodeMAC(req.Proof); !ok {
		return nil, errMalformed
	}
	return encodeFrame(helperRequestJSON{
		V: 1, Op: "enroll", KID: hex.EncodeToString(req.KID[:]), X: base64.StdEncoding.EncodeToString(req.X),
		DK: base64.StdEncoding.EncodeToString(req.DK), M: req.Model, Proof: req.Proof,
	})
}

// DecodeHelperRequest parses one request frame as EncodeHelperRequest writes
// it: ASCII, at most 4096 bytes, exact keys and types, ending in a single "\n".
func DecodeHelperRequest(frame []byte) (HelperRequest, error) {
	o, err := parseFrame(frame, []string{"v", "op", "kid", "x", "dk", "proof"}, []string{"m"})
	defer o.clear()
	if err != nil {
		return HelperRequest{}, err
	}
	var req HelperRequest
	op, ok := o.str("op")
	if !ok || op != "enroll" {
		return HelperRequest{}, errMalformed
	}
	kid, ok := o.str("kid")
	if !ok || len(kid) != 2*len(req.KID) || !isLowerHex(kid) {
		return HelperRequest{}, errMalformed
	}
	if _, err := hex.Decode(req.KID[:], []byte(kid)); err != nil {
		return HelperRequest{}, errMalformed
	}
	x, ok := o.str("x")
	if !ok {
		return HelperRequest{}, errMalformed
	}
	if req.X, ok = decodeStd32(x); !ok {
		return HelperRequest{}, errMalformed
	}
	dk, ok := o.str("dk")
	if !ok {
		return HelperRequest{}, errMalformed
	}
	if req.DK, ok = decodeDeviceKey(dk); !ok {
		return HelperRequest{}, errMalformed
	}
	if req.Proof, ok = o.str("proof"); !ok {
		return HelperRequest{}, errMalformed
	}
	if _, ok := decodeMAC(req.Proof); !ok {
		return HelperRequest{}, errMalformed
	}
	if _, present := o["m"]; present {
		if req.Model, ok = o.str("m"); !ok || req.Model == "" || !validModel(req.Model) {
			return HelperRequest{}, errMalformed
		}
	}
	return req, nil
}

// EncodeHelperResponse validates resp and returns its frame.
func EncodeHelperResponse(resp HelperResponse) ([]byte, error) {
	if resp.OK {
		if !validSealed(resp.Sealed) || resp.Error != "" {
			return nil, errMalformed
		}
		return encodeFrame(helperSuccessJSON{V: 1, OK: true, New: resp.New, Sealed: resp.Sealed})
	}
	if !slices.Contains(helperCodes, resp.Error) || resp.New || resp.Sealed != "" {
		return nil, errMalformed
	}
	return encodeFrame(helperFailureJSON{V: 1, OK: false, Error: string(resp.Error)})
}

// DecodeHelperResponse parses one response frame: {"v":1,"ok":true,"new":…,"sealed":…}
// or {"v":1,"ok":false,"error":…}, with the rules of DecodeHelperRequest.
func DecodeHelperResponse(frame []byte) (HelperResponse, error) {
	o, err := parseFrame(frame, []string{"v", "ok"}, []string{"new", "sealed", "error"})
	if err != nil {
		return HelperResponse{}, err
	}
	var resp HelperResponse
	var ok bool
	if resp.OK, ok = o.boolean("ok"); !ok {
		return HelperResponse{}, errMalformed
	}
	_, hasNew := o["new"]
	_, hasSealed := o["sealed"]
	_, hasError := o["error"]
	if resp.OK {
		if !hasNew || !hasSealed || hasError {
			return HelperResponse{}, errMalformed
		}
		if resp.New, ok = o.boolean("new"); !ok {
			return HelperResponse{}, errMalformed
		}
		if resp.Sealed, ok = o.str("sealed"); !ok || !validSealed(resp.Sealed) {
			return HelperResponse{}, errMalformed
		}
		return resp, nil
	}
	if hasNew || hasSealed || !hasError {
		return HelperResponse{}, errMalformed
	}
	code, ok := o.str("error")
	if !ok || !slices.Contains(helperCodes, ErrorCode(code)) {
		return HelperResponse{}, errMalformed
	}
	resp.Error = ErrorCode(code)
	return resp, nil
}

func encodeFrame(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > maxHelperFrame {
		clear(data)
		return nil, errMalformed
	}
	return data, nil
}

// parseFrame parses one "\n"-terminated line of at most 4096 bytes.
func parseFrame(frame []byte, required, optional []string) (object, error) {
	line, ok := bytes.CutSuffix(frame, []byte("\n"))
	if !ok || len(frame) > maxHelperFrame || bytes.ContainsAny(line, "\r\n") {
		return nil, errMalformed
	}
	return parseObject(line, required, optional)
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// decodeStd32 decodes 32 bytes in canonical padded standard base64.
func decodeStd32(value string) ([]byte, bool) {
	if len(value) != base64.StdEncoding.EncodedLen(keySize) || bytes.ContainsAny([]byte(value), "\r\n") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != keySize {
		return nil, false
	}
	return decoded, true
}

// UnixHelper implements Helper over the helper's socket: dial, deadline, one line each way.
type UnixHelper struct {
	Path    string
	Timeout time.Duration // 3 s in the relay; zero selects 3 s
}

// Enroll sends req to the helper and returns its answer. An error means the
// helper was unreachable, too slow or answered something invalid.
func (h UnixHelper) Enroll(ctx context.Context, req HelperRequest) (HelperResponse, error) {
	frame, err := EncodeHelperRequest(req)
	defer clear(frame)
	if err != nil {
		return HelperResponse{}, err
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = defaultHelperTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", h.Path)
	if err != nil {
		return HelperResponse{}, errHelper
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return HelperResponse{}, errHelper
	}
	// A cancelled ctx interrupts the exchange at once.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(frame); err != nil {
		return HelperResponse{}, errHelper
	}
	var buffer [maxHelperFrame]byte
	defer clear(buffer[:])
	n := 0
	for {
		read, err := conn.Read(buffer[n:])
		n += read
		if end := bytes.IndexByte(buffer[:n], '\n'); end >= 0 {
			if end != n-1 {
				return HelperResponse{}, errHelper
			}
			break
		}
		if err != nil || n == len(buffer) {
			return HelperResponse{}, errHelper
		}
	}
	resp, err := DecodeHelperResponse(buffer[:n])
	if err != nil {
		return HelperResponse{}, errHelper
	}
	return resp, nil
}
