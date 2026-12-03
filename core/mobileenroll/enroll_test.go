package mobileenroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/enrollclient"
)

// vectorRequest is the request of §11.3, built from the reference vector.
const vectorRequest = `{"v":1,"host":"203.0.113.10","port":443,"sni":"relay.example.com","pin":"6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872","codeRelayKey":"/LyLs7S/brSaCuDReokqjn89a8yNoyzhwvEokkuusNk=","devicePublicKey":"ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=","proofKey":"CincNzOGopAMh2Eogkcwc1fU7LqarF3NKGA03lsTeoc=","sealKey":"Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8=","model":"iPhone"}`

const vectorResult = `{"v":1,"ok":true,"new":true,"name":"home.1","addresses":["10.66.66.3/32","fd66:66::3/128"],"presharedKey":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4A=","relayKey":"gYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6A="}`

func decoded(t *testing.T, value string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sequence(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

// inject replaces the client for one test.
func inject(t *testing.T, f func(context.Context, enrollclient.Params) (enrollclient.Result, error)) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	previous := enroll
	enroll = func(ctx context.Context, p enrollclient.Params) (enrollclient.Result, error) {
		calls.Add(1)
		return f(ctx, p)
	}
	t.Cleanup(func() { enroll = previous })
	return &calls
}

func TestEnrollPassesParamsAndEncodesResult(t *testing.T) {
	pin, _ := hex.DecodeString("6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872")
	want := enrollclient.Params{
		Host: netip.MustParseAddr("203.0.113.10"), Port: 443, ServerName: "relay.example.com", Pin: pin,
		CodeRelayKey:    decoded(t, "/LyLs7S/brSaCuDReokqjn89a8yNoyzhwvEokkuusNk="),
		DevicePublicKey: decoded(t, "ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY="),
		ProofKey:        decoded(t, "CincNzOGopAMh2Eogkcwc1fU7LqarF3NKGA03lsTeoc="),
		SealKey:         decoded(t, "Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8="),
		Model:           "iPhone", Transport: enrollclient.TransportAuto,
	}
	var got enrollclient.Params
	inject(t, func(_ context.Context, p enrollclient.Params) (enrollclient.Result, error) {
		got = p
		got.CodeRelayKey, got.ProofKey, got.SealKey = bytes.Clone(p.CodeRelayKey), bytes.Clone(p.ProofKey), bytes.Clone(p.SealKey)
		return enrollclient.Result{New: true, Registration: cuvenenroll.Registration{
			Name:         "home.1",
			Addresses:    []netip.Prefix{netip.MustParsePrefix("10.66.66.3/32"), netip.MustParsePrefix("fd66:66::3/128")},
			PresharedKey: sequence(0x61, 32), RelayKey: sequence(0x81, 32),
		}}, nil
	})
	result, err := NewEnroller().Enroll(vectorRequest)
	if err != nil || result != vectorResult {
		t.Fatalf("Enroll: %s, %v", result, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("params differ:\n got %+v\nwant %+v", got, want)
	}

	// The optional keys may be absent, in any order.
	minimal := `{"sealKey":"Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8=","proofKey":"CincNzOGopAMh2Eogkcwc1fU7LqarF3NKGA03lsTeoc=","devicePublicKey":"ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=","codeRelayKey":"/LyLs7S/brSaCuDReokqjn89a8yNoyzhwvEokkuusNk=","port":65535,"host":"2001:db8::10","pin":"6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872","v":1}`
	if _, err := NewEnroller().Enroll(minimal); err != nil || got.ServerName != "" || got.Model != "" || got.Port != 65535 {
		t.Fatalf("minimal request: %+v, %v", got, err)
	}
}

func TestEnrollFailureResults(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{&cuvenenroll.Error{Code: cuvenenroll.ErrFull}, `{"v":1,"ok":false,"error":"full","retryAfter":0}`},
		{&cuvenenroll.Error{Code: cuvenenroll.ErrFull, RetryAfter: 5 * time.Second}, `{"v":1,"ok":false,"error":"full","retryAfter":0}`},
		{&cuvenenroll.Error{Code: cuvenenroll.ErrBusy, RetryAfter: 1500 * time.Millisecond}, `{"v":1,"ok":false,"error":"busy","retryAfter":2}`},
		{&cuvenenroll.Error{Code: cuvenenroll.ErrRateLimited, RetryAfter: 3 * time.Second}, `{"v":1,"ok":false,"error":"rate_limited","retryAfter":3}`},
		{&cuvenenroll.Error{Code: cuvenenroll.ErrPinMismatch}, `{"v":1,"ok":false,"error":"pin_mismatch","retryAfter":0}`},
		{errors.New("other"), `{"v":1,"ok":false,"error":"protocol","retryAfter":0}`},
	} {
		inject(t, func(context.Context, enrollclient.Params) (enrollclient.Result, error) {
			return enrollclient.Result{}, test.err
		})
		if result, err := NewEnroller().Enroll(vectorRequest); err != nil || result != test.want {
			t.Errorf("%v: %s, %v", test.err, result, err)
		}
	}
}

func TestEnrollRejectsInvalidRequests(t *testing.T) {
	calls := inject(t, func(context.Context, enrollclient.Params) (enrollclient.Result, error) {
		return enrollclient.Result{}, nil
	})
	replace := func(old, new string) string {
		if !strings.Contains(vectorRequest, old) {
			t.Fatalf("no %q in the request", old)
		}
		return strings.Replace(vectorRequest, old, new, 1)
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	nonCanonical := "7f///////////////////////////////////////38="
	for name, request := range map[string]string{
		"hostname":            replace(`"203.0.113.10"`, `"relay.example.com"`),
		"host with zone":      replace(`"203.0.113.10"`, `"fe80::1%en0"`),
		"host leading zero":   replace(`"203.0.113.10"`, `"203.0.113.010"`),
		"port 0":              replace(`"port":443`, `"port":0`),
		"port 65536":          replace(`"port":443`, `"port":65536`),
		"port string":         replace(`"port":443`, `"port":"443"`),
		"port float":          replace(`"port":443`, `"port":443.0`),
		"neither sni nor pin": replace(`"sni":"relay.example.com","pin":"6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872",`, ``),
		"sni empty":           replace(`"relay.example.com"`, `""`),
		"sni uppercase":       replace(`"relay.example.com"`, `"Relay.example.com"`),
		"pin uppercase":       replace(`6fb70382ae`, `6FB70382AE`),
		"pin short":           replace(`6fb70382ae`, `6fb70382a`),
		"31-byte key":         replace(`/LyLs7S/brSaCuDReokqjn89a8yNoyzhwvEokkuusNk=`, short),
		"zero key":            replace(`CincNzOGopAMh2Eogkcwc1fU7LqarF3NKGA03lsTeoc=`, base64.StdEncoding.EncodeToString(make([]byte, 32))),
		"unpadded key":        replace(`Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8=`, `Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8`),
		"non-canonical dk":    replace(`ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=`, nonCanonical),
		"unknown key":         replace(`"v":1,`, `"v":1,"transport":"tcp",`),
		"duplicate key":       replace(`"v":1,`, `"v":1,"port":443,`),
		"missing key":         replace(`,"sealKey":"Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8="`, ``),
		"model Android":       replace(`"iPhone"`, `"Android"`),
		"model empty":         replace(`"iPhone"`, `""`),
		"v 2":                 replace(`"v":1`, `"v":2`),
		"non-ASCII":           replace(`"iPhone"`, `"iPhoné"`),
		"trailing data":       vectorRequest + "{}",
		"empty":               "",
		"array":               "[" + vectorRequest + "]",
	} {
		result, err := NewEnroller().Enroll(request)
		if err == nil || result != "" {
			t.Errorf("%s: accepted: %s", name, result)
			continue
		}
		for _, secret := range []string{"/LyLs7S/brSa", "CincNzOGopAM", "Elr+4xUDqKri"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error exposes a key: %v", name, err)
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("the client ran %d times for invalid requests", calls.Load())
	}
}

func TestCancel(t *testing.T) {
	calls := inject(t, func(ctx context.Context, _ enrollclient.Params) (enrollclient.Result, error) {
		<-ctx.Done()
		return enrollclient.Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrCancelled}
	})
	cancelled := `{"v":1,"ok":false,"error":"cancelled","retryAfter":0}`

	// Cancel before Enroll: the client never runs.
	before := NewEnroller()
	before.Cancel()
	if result, err := before.Enroll(vectorRequest); err != nil || result != cancelled || calls.Load() != 0 {
		t.Fatalf("cancel before Enroll: %s, %v, %d calls", result, err, calls.Load())
	}

	// Cancel from another goroutine ends a running Enroll.
	during := NewEnroller()
	time.AfterFunc(50*time.Millisecond, during.Cancel)
	if result, err := during.Enroll(vectorRequest); err != nil || result != cancelled || calls.Load() != 1 {
		t.Fatalf("cancel during Enroll: %s, %v", result, err)
	}

	// gomobile's default constructor makes a zero Enroller.
	var zero Enroller
	zero.Cancel()
	if result, err := zero.Enroll(vectorRequest); err != nil || result != cancelled {
		t.Fatalf("zero Enroller: %s, %v", result, err)
	}
}
