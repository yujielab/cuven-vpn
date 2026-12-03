package cuvenenroll

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const vectorRequestBody = `{"v":1,"dk":"ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=","m":"iPhone","proof":"7ZwYO8hoo7zE8yvCdVufnELL50abhe6LLOULGd0zTjc"}`

func TestRequestCodec(t *testing.T) {
	v := loadVectors(t)
	req := Request{DK: v.bytes(t, "devicePublicKey"), Model: "iPhone", Proof: v["proof"]}
	body, err := EncodeRequest(req)
	if err != nil || string(body) != vectorRequestBody {
		t.Fatalf("EncodeRequest: %s, %v", body, err)
	}
	got, err := DecodeRequest(strings.NewReader(vectorRequestBody))
	if err != nil || !reflect.DeepEqual(got, req) {
		t.Fatalf("DecodeRequest: %+v, %v", got, err)
	}
	bare := `{"proof":"` + v["proof"] + `","dk":"` + v["devicePublicKey"] + `","v":1}`
	if got, err := DecodeRequest(strings.NewReader(bare)); err != nil || got.Model != "" {
		t.Fatalf("request without a model in another key order: %v", err)
	}
	if body, err := EncodeRequest(Request{DK: req.DK, Proof: req.Proof}); err != nil || bytes.Contains(body, []byte(`"m"`)) {
		t.Fatalf("request without a model: %s, %v", body, err)
	}

	topBit := bytes.Clone(req.DK)
	topBit[31] |= 0x80
	for name, bad := range map[string]Request{
		"short dk":     {DK: req.DK[:31], Proof: req.Proof},
		"zero dk":      {DK: make([]byte, 32), Proof: req.Proof},
		"top bit":      {DK: topBit, Proof: req.Proof},
		"model":        {DK: req.DK, Model: "Android", Proof: req.Proof},
		"proof":        {DK: req.DK, Proof: req.Proof[:42]},
		"padded proof": {DK: req.DK, Proof: req.Proof + "="},
	} {
		if _, err := EncodeRequest(bad); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}

	dk, proof := v["devicePublicKey"], v["proof"]
	nonCanonical := base64.StdEncoding.EncodeToString(littleEndian("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"))
	for name, body := range map[string]string{
		"unknown key":     strings.Replace(vectorRequestBody, `"v":1,`, `"v":1,"x":1,`, 1),
		"duplicate key":   strings.Replace(vectorRequestBody, `"v":1,`, `"v":1,"m":"iPad",`, 1),
		"duplicate v":     strings.Replace(vectorRequestBody, `"v":1,`, `"v":1,"v":1,`, 1),
		"missing v":       strings.Replace(vectorRequestBody, `"v":1,`, ``, 1),
		"missing dk":      strings.Replace(vectorRequestBody, `"dk":"`+dk+`",`, ``, 1),
		"missing proof":   strings.Replace(vectorRequestBody, `,"proof":"`+proof+`"`, ``, 1),
		"v 2":             strings.Replace(vectorRequestBody, `"v":1`, `"v":2`, 1),
		"v string":        strings.Replace(vectorRequestBody, `"v":1`, `"v":"1"`, 1),
		"v float":         strings.Replace(vectorRequestBody, `"v":1`, `"v":1.0`, 1),
		"dk number":       strings.Replace(vectorRequestBody, `"`+dk+`"`, `1`, 1),
		"dk unpadded":     strings.Replace(vectorRequestBody, dk, strings.TrimRight(dk, "="), 1),
		"dk url alphabet": strings.Replace(vectorRequestBody, dk, strings.NewReplacer("+", "-", "/", "_").Replace(dk), 1),
		"dk zero":         strings.Replace(vectorRequestBody, dk, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1),
		"dk u = p":        strings.Replace(vectorRequestBody, dk, nonCanonical, 1),
		"m empty":         strings.Replace(vectorRequestBody, `"iPhone"`, `""`, 1),
		"m Android":       strings.Replace(vectorRequestBody, `"iPhone"`, `"Android"`, 1),
		"m lowercase":     strings.Replace(vectorRequestBody, `"iPhone"`, `"iphone"`, 1),
		"m number":        strings.Replace(vectorRequestBody, `"iPhone"`, `1`, 1),
		"m null":          strings.Replace(vectorRequestBody, `"iPhone"`, `null`, 1),
		"proof padded":    strings.Replace(vectorRequestBody, proof, proof+"=", 1),
		"proof short":     strings.Replace(vectorRequestBody, proof, proof[:42], 1),
		"proof standard":  strings.Replace(vectorRequestBody, proof, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1),
		"non-ASCII":       strings.Replace(vectorRequestBody, `"iPhone"`, `"iPhoné"`, 1),
		"trailing object": vectorRequestBody + "{}",
		"array":           "[" + vectorRequestBody + "]",
		"empty":           "",
		"too long":        strings.Replace(vectorRequestBody, `{"v":1,`, `{"v":1,`+strings.Repeat(" ", 1025-len(vectorRequestBody)), 1),
	} {
		if body == vectorRequestBody {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := DecodeRequest(strings.NewReader(body)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// White space up to the limit is accepted.
	padded := strings.Replace(vectorRequestBody, `{"v":1,`, `{"v":1,`+strings.Repeat(" ", 1024-len(vectorRequestBody)), 1)
	if _, err := DecodeRequest(strings.NewReader(padded)); err != nil || len(padded) != 1024 {
		t.Fatalf("1024-byte body: %v", err)
	}
}

func TestHelloCodec(t *testing.T) {
	v := loadVectors(t)
	hello := v["hello"]
	for _, a := range []HelloAnswer{{Hello: hello}, {Hello: hello, Revoked: true}} {
		body, err := EncodeHello(a)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"v":1,"hello":"` + hello + `"}`
		if a.Revoked {
			want = `{"v":1,"error":"revoked","hello":"` + hello + `"}`
		}
		if string(body) != want {
			t.Fatalf("EncodeHello: %s", body)
		}
		if got, err := DecodeHello(bytes.NewReader(body)); err != nil || got != a {
			t.Fatalf("DecodeHello: %+v, %v", got, err)
		}
	}
	if _, err := EncodeHello(HelloAnswer{Hello: hello[:42]}); err == nil {
		t.Fatal("encoded a short hello")
	}
	ok := `{"v":1,"hello":"` + hello + `"}`
	for name, body := range map[string]string{
		"no hello":      `{"v":1}`,
		"other error":   `{"v":1,"error":"full","hello":"` + hello + `"}`,
		"error only":    `{"v":1,"error":"revoked"}`,
		"unknown key":   `{"v":1,"hello":"` + hello + `","x":1}`,
		"duplicate key": `{"v":1,"hello":"` + hello + `","hello":"` + hello + `"}`,
		"hello number":  `{"v":1,"hello":1}`,
		"hello padded":  `{"v":1,"hello":"` + hello + `="}`,
		"v 2":           `{"v":2,"hello":"` + hello + `"}`,
		"too long":      strings.Replace(ok, `{"v":1,`, `{"v":1,`+strings.Repeat(" ", 257-len(ok)), 1),
		"non-ASCII":     `{"v":1,"hello":"` + hello + `","é":1}`,
	} {
		if _, err := DecodeHello(strings.NewReader(body)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestSuccessCodec(t *testing.T) {
	v := loadVectors(t)
	sealed := v["sealed"]
	for _, s := range []Success{{New: true, Sealed: sealed}, {New: false, Sealed: sealed}} {
		body, err := EncodeSuccess(s)
		if err != nil {
			t.Fatal(err)
		}
		if want := `{"v":1,"new":` + map[bool]string{true: "true", false: "false"}[s.New] + `,"sealed":"` + sealed + `"}`; string(body) != want {
			t.Fatalf("EncodeSuccess: %s", body)
		}
		if got, err := DecodeSuccess(bytes.NewReader(body)); err != nil || got != s {
			t.Fatalf("DecodeSuccess: %v", err)
		}
	}
	long := base64.RawURLEncoding.EncodeToString(make([]byte, 769)) // 1026 characters
	for name, s := range map[string]Success{"empty": {}, "padded": {Sealed: sealed + "="}, "long": {Sealed: long}, "short": {Sealed: "AAAA"}} {
		if _, err := EncodeSuccess(s); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	for name, body := range map[string]string{
		"new string":    `{"v":1,"new":"true","sealed":"` + sealed + `"}`,
		"new number":    `{"v":1,"new":1,"sealed":"` + sealed + `"}`,
		"no new":        `{"v":1,"sealed":"` + sealed + `"}`,
		"extra key":     `{"v":1,"new":true,"sealed":"` + sealed + `","name":"home.1"}`,
		"sealed long":   `{"v":1,"new":true,"sealed":"` + long + `"}`,
		"sealed std":    `{"v":1,"new":true,"sealed":"` + base64.StdEncoding.EncodeToString(make([]byte, 64)) + `"}`,
		"error body":    `{"v":1,"error":"full"}`,
		"v missing":     `{"new":true,"sealed":"` + sealed + `"}`,
		"duplicate":     `{"v":1,"new":true,"new":true,"sealed":"` + sealed + `"}`,
		"not an object": `"` + sealed + `"`,
	} {
		if _, err := DecodeSuccess(strings.NewReader(body)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestErrorCodec(t *testing.T) {
	statuses := map[ErrorCode]int{
		ErrBadRequest: 400, ErrBadProof: 403, ErrDeviceRevoked: 403, ErrConflict: 409, ErrFull: 409,
		ErrPoolFull: 409, ErrExpired: 410, ErrClosed: 410, ErrRevoked: 410, ErrRateLimited: 429,
		ErrBusy: 503, ErrServerError: 500,
	}
	for code, status := range statuses {
		if StatusFor(code) != status {
			t.Errorf("%s: status %d", code, StatusFor(code))
		}
		body, err := EncodeError(code)
		if err != nil || string(body) != `{"v":1,"error":"`+string(code)+`"}` {
			t.Fatalf("EncodeError(%s): %s, %v", code, body, err)
		}
		if got, err := DecodeError(bytes.NewReader(body)); err != nil || got != code {
			t.Fatalf("DecodeError(%s): %v", code, err)
		}
	}
	for _, code := range []ErrorCode{ErrNetwork, ErrTLS, ErrPinMismatch, ErrNotFound, ErrProtocol, ErrTimeout, ErrCancelled, "", "other"} {
		if StatusFor(code) != 0 {
			t.Errorf("client code %q has a status", code)
		}
		if _, err := EncodeError(code); err == nil {
			t.Errorf("encoded client code %q", code)
		}
		if _, err := DecodeError(strings.NewReader(`{"v":1,"error":"` + string(code) + `"}`)); err == nil {
			t.Errorf("decoded client code %q", code)
		}
	}
	for name, body := range map[string]string{
		"extra key":  `{"v":1,"error":"full","retry":2}`,
		"number":     `{"v":1,"error":409}`,
		"no v":       `{"error":"full"}`,
		"uppercase":  `{"v":1,"error":"FULL"}`,
		"too long":   `{"v":1,"error":"full"` + strings.Repeat(" ", 256) + `}`,
		"two values": `{"v":1,"error":"full"}{"v":1,"error":"full"}`,
	} {
		if _, err := DecodeError(strings.NewReader(body)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	err := error(&Error{Code: ErrFull, RetryAfter: 2 * time.Second})
	var enrollErr *Error
	if err.Error() != "device enrollment: full" || !errors.As(err, &enrollErr) || enrollErr.Code != ErrFull {
		t.Fatalf("error text %q", err)
	}
}
