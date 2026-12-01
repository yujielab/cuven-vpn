package cuvenenroll

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const vectorHelperRequest = `{"v":1,"op":"enroll","kid":"692d9709db2cc2b2","x":"srKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrI=","dk":"ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=","m":"iPhone","proof":"7ZwYO8hoo7zE8yvCdVufnELL50abhe6LLOULGd0zTjc"}` + "\n"

func vectorHelperRequestValue(t *testing.T, v vectors) HelperRequest {
	return HelperRequest{KID: v.kid(t), X: v.bytes(t, "ekmProof"), DK: v.bytes(t, "devicePublicKey"), Model: "iPhone", Proof: v["proof"]}
}

func TestHelperRequestCodec(t *testing.T) {
	v := loadVectors(t)
	req := vectorHelperRequestValue(t, v)
	frame, err := EncodeHelperRequest(req)
	if err != nil || string(frame) != vectorHelperRequest {
		t.Fatalf("EncodeHelperRequest: %s, %v", frame, err)
	}
	got, err := DecodeHelperRequest([]byte(vectorHelperRequest))
	if err != nil || !reflect.DeepEqual(got, req) {
		t.Fatalf("DecodeHelperRequest: %v", err)
	}
	noModel := req
	noModel.Model = ""
	if frame, err := EncodeHelperRequest(noModel); err != nil || bytes.Contains(frame, []byte(`"m"`)) {
		t.Fatalf("no model: %s, %v", frame, err)
	} else if got, err := DecodeHelperRequest(frame); err != nil || !reflect.DeepEqual(got, noModel) {
		t.Fatalf("no model round trip: %v", err)
	}
	for name, mutate := range map[string]func(*HelperRequest){
		"short x":  func(r *HelperRequest) { r.X = r.X[:31] },
		"zero dk":  func(r *HelperRequest) { r.DK = make([]byte, 32) },
		"model":    func(r *HelperRequest) { r.Model = "Android" },
		"no proof": func(r *HelperRequest) { r.Proof = "" },
	} {
		bad := req
		mutate(&bad)
		if _, err := EncodeHelperRequest(bad); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}

	line := strings.TrimSuffix(vectorHelperRequest, "\n")
	replace := func(old, new string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("no %q in the frame", old)
		}
		return strings.Replace(line, old, new, 1) + "\n"
	}
	for name, frame := range map[string]string{
		"no newline":     line,
		"two newlines":   vectorHelperRequest + "\n",
		"CRLF":           line + "\r\n",
		"inner newline":  replace(`,"op"`, ",\n"+`"op"`),
		"unknown key":    replace(`"v":1,`, `"v":1,"x2":1,`),
		"duplicate key":  replace(`"v":1,`, `"v":1,"op":"enroll",`),
		"v 2":            replace(`"v":1`, `"v":2`),
		"v string":       replace(`"v":1`, `"v":"1"`),
		"op":             replace(`"enroll"`, `"recover"`),
		"op number":      replace(`"enroll"`, `1`),
		"kid uppercase":  replace(`692d9709db2cc2b2`, `692D9709DB2CC2B2`),
		"kid short":      replace(`692d9709db2cc2b2`, `692d9709db2cc2`),
		"kid number":     replace(`"692d9709db2cc2b2"`, `1`),
		"x unpadded":     replace(`srI="`, `srI"`),
		"x url":          replace(`"srKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrI="`, `"srKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrI-"`),
		"x number":       replace(`"srKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrI="`, `1`),
		"dk noncanon":    replace(`ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=`, `7f///////////////////////////////////////38=`),
		"m empty":        replace(`"iPhone"`, `""`),
		"m Android":      replace(`"iPhone"`, `"Android"`),
		"proof padded":   replace(`Tjc"`, `Tjc="`),
		"missing proof":  replace(`,"proof":"7ZwYO8hoo7zE8yvCdVufnELL50abhe6LLOULGd0zTjc"`, ``),
		"non-ASCII":      replace(`"iPhone"`, `"iPhoné"`),
		"too long":       replace(`"v":1,`, `"v":1,`+strings.Repeat(" ", 4096-len(vectorHelperRequest)+1)),
		"trailing value": line + "{}\n",
	} {
		if _, err := DecodeHelperRequest([]byte(frame)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// White space up to the limit is accepted.
	if _, err := DecodeHelperRequest([]byte(replace(`"v":1,`, `"v":1,`+strings.Repeat(" ", 4096-len(vectorHelperRequest))))); err != nil {
		t.Fatalf("4096-byte frame: %v", err)
	}
}

func TestHelperResponseCodec(t *testing.T) {
	v := loadVectors(t)
	sealed := v["sealed"]
	for _, resp := range []HelperResponse{
		{OK: true, New: true, Sealed: sealed},
		{OK: true, Sealed: sealed},
		{Error: ErrFull},
		{Error: ErrServerError},
	} {
		frame, err := EncodeHelperResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeHelperResponse(frame); err != nil || got != resp {
			t.Fatalf("round trip of %+v: %v", resp, err)
		}
	}
	if frame, _ := EncodeHelperResponse(HelperResponse{Error: ErrFull}); string(frame) != `{"v":1,"ok":false,"error":"full"}`+"\n" {
		t.Fatalf("failure frame %q", frame)
	}
	if frame, _ := EncodeHelperResponse(HelperResponse{OK: true, New: true, Sealed: sealed}); string(frame) != `{"v":1,"ok":true,"new":true,"sealed":"`+sealed+`"}`+"\n" {
		t.Fatalf("success frame %q", frame)
	}
	for name, resp := range map[string]HelperResponse{
		"revoked":         {Error: ErrRevoked},
		"rate limited":    {Error: ErrRateLimited},
		"client code":     {Error: ErrProtocol},
		"no code":         {},
		"ok with error":   {OK: true, Sealed: sealed, Error: ErrFull},
		"ok without seal": {OK: true},
		"error with seal": {Error: ErrFull, Sealed: sealed},
	} {
		if _, err := EncodeHelperResponse(resp); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	for name, frame := range map[string]string{
		"revoked":        `{"v":1,"ok":false,"error":"revoked"}`,
		"rate limited":   `{"v":1,"ok":false,"error":"rate_limited"}`,
		"ok error":       `{"v":1,"ok":true,"error":"full"}`,
		"ok without new": `{"v":1,"ok":true,"sealed":"` + sealed + `"}`,
		"error with new": `{"v":1,"ok":false,"new":false,"error":"full"}`,
		"ok string":      `{"v":1,"ok":"false","error":"full"}`,
		"unknown key":    `{"v":1,"ok":false,"error":"full","x":1}`,
		"duplicate key":  `{"v":1,"ok":false,"ok":false,"error":"full"}`,
		"no v":           `{"ok":false,"error":"full"}`,
		"bad sealed":     `{"v":1,"ok":true,"new":true,"sealed":"` + sealed + `="}`,
	} {
		if _, err := DecodeHelperResponse([]byte(frame + "\n")); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := DecodeHelperResponse([]byte(`{"v":1,"ok":false,"error":"full"}`)); err == nil {
		t.Error("decoded a frame without a newline")
	}
}

// serveHelper answers each connection on a new socket with answer, which
// receives the request line.
func serveHelper(t *testing.T, answer func(line []byte) []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				if out := answer(line); out != nil {
					conn.Write(out)
				}
			}()
		}
	}()
	return path
}

func TestUnixHelper(t *testing.T) {
	v := loadVectors(t)
	req := vectorHelperRequestValue(t, v)
	want := HelperResponse{OK: true, New: true, Sealed: v["sealed"]}
	path := serveHelper(t, func(line []byte) []byte {
		got, err := DecodeHelperRequest(line)
		if err != nil || !reflect.DeepEqual(got, req) {
			return []byte("{}\n")
		}
		frame, _ := EncodeHelperResponse(want)
		return frame
	})
	got, err := UnixHelper{Path: path, Timeout: time.Second}.Enroll(t.Context(), req)
	if err != nil || got != want {
		t.Fatalf("Enroll: %+v, %v", got, err)
	}

	for name, answer := range map[string]func([]byte) []byte{
		"invalid answer":    func([]byte) []byte { return []byte(`{"v":1,"ok":false,"error":"revoked"}` + "\n") },
		"no newline":        func([]byte) []byte { return []byte(`{"v":1,"ok":false,"error":"full"}`) },
		"data after answer": func([]byte) []byte { return []byte(`{"v":1,"ok":false,"error":"full"}` + "\nx") },
		"too long":          func([]byte) []byte { return bytes.Repeat([]byte(" "), maxHelperFrame+1) },
		"closed":            func([]byte) []byte { return nil },
	} {
		path := serveHelper(t, answer)
		if _, err := (UnixHelper{Path: path, Timeout: time.Second}).Enroll(t.Context(), req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	silent := serveHelper(t, func([]byte) []byte {
		time.Sleep(2 * time.Second)
		return nil
	})
	start := time.Now()
	if _, err := (UnixHelper{Path: silent, Timeout: 200 * time.Millisecond}).Enroll(t.Context(), req); err == nil || time.Since(start) > time.Second {
		t.Fatalf("slow helper: %v after %v", err, time.Since(start))
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if _, err := (UnixHelper{Path: silent}).Enroll(ctx, req); err == nil || time.Since(start) > time.Second {
		t.Fatalf("cancelled: %v after %v", err, time.Since(start))
	}
	if _, err := (UnixHelper{Path: filepath.Join(t.TempDir(), "missing.sock")}).Enroll(t.Context(), req); err == nil {
		t.Fatal("reached a missing socket")
	}
	bad := req
	bad.X = nil
	if _, err := (UnixHelper{Path: path}).Enroll(t.Context(), bad); err == nil {
		t.Fatal("sent an invalid request")
	}
}
