package wg

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// decoyAnswer sends one request on the carrier's HTTP/3 connection and returns the answer without its Date.
func decoyAnswer(t *testing.T, c *https3Carrier, r *http.Request) (int, http.Header, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := c.client.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.CancelRead(0)
	if err := stream.SendRequestHeader(r.WithContext(ctx)); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	header := response.Header.Clone()
	header.Del("Date")
	return response.StatusCode, header, body
}

// TestAlternatesNeverReachTheDecoy pins M6's delivery: the relay sends ae only on an authorized carrier that asked
// for alt. A relay with -alternate-endpoint answers every request that is not an authorized carrier (a website GET,
// an unauthorized CONNECT-UDP, a CONNECT-UDP with a wrong bearer) byte for byte as a relay without it, and no answer
// names an alternate; the authorized carrier on the same relay does get them (the control).
func TestAlternatesNeverReachTheDecoy(t *testing.T) {
	withAlternates(t, true)
	alt := netip.MustParseAddrPort("127.0.0.77:443")
	answers := map[bool][][]any{}
	for _, offer := range []bool{false, true} {
		var n cuventransport.Negotiation
		if offer {
			n = cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegAlt),
				Extras: func(cuventransport.NegSet) cuventransport.RelayExtras {
					return cuventransport.RelayExtras{Alternates: [cuventransport.MaxRelayAlternates]netip.AddrPort{alt}}
				}}
		}
		env := itestStart(t, cuventransport.RelayConfig{Negotiation: n}, cuventransport.HTTPS3Options{})
		env.cfg.Carriers = []Carrier{CarrierHTTPS3}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		tunnel, err := Open(ctx, env.cfg, 1280)
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		awaitCarrier(t, tunnel)
		learned, _ := tunnel.LearnedAlternates()
		if got := len(learned) == 1 && learned[0] == alt.String(); got != offer {
			t.Fatalf("offer %v: the authorized carrier learned %v", offer, learned)
		}
		c := tunnel.mgr.current.Load().conn.(*https3Carrier)
		u := func(path string) *url.URL { return &url.URL{Scheme: "https", Host: c.authority, Path: path} }
		connect := func(path, authorization string) *http.Request {
			return &http.Request{Method: http.MethodConnect, Proto: cuventransport.ConnectUDPProtocol, Host: c.authority,
				URL: u(path), Header: http.Header{http3.CapsuleProtocolHeader: {"?1"}, "Authorization": {authorization}}}
		}
		udpPath := cuventransport.UDPTermPath(netip.MustParseAddrPort("192.0.2.9:4433"))
		for _, r := range []*http.Request{
			{Method: http.MethodGet, Host: c.authority, URL: u("/"), Header: http.Header{}},
			{Method: http.MethodGet, Host: c.authority, URL: u("/.well-known/masque/udp/"), Header: http.Header{}},
			connect(udpPath, ""),
			connect(udpPath, "Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		} {
			status, header, body := decoyAnswer(t, c, r)
			answers[offer] = append(answers[offer], []any{status, header, body})
			for k, v := range header {
				if strings.HasPrefix(strings.ToLower(k), "cuven-relay") || strings.Contains(strings.Join(v, " "), "ae=") {
					t.Fatalf("offer %v: a request that is not a carrier got %s: %v", offer, k, v)
				}
			}
			if bytes.Contains(body, []byte(alt.Addr().String())) {
				t.Fatalf("offer %v: a decoy body names the alternate", offer)
			}
		}
	}
	for i := range answers[false] {
		before, after := answers[false][i], answers[true][i]
		if before[0] != after[0] || !reflect.DeepEqual(before[1], after[1]) || !bytes.Equal(before[2].([]byte), after[2].([]byte)) {
			t.Fatalf("request %d: without alternates %v %v (%d B), with them %v %v (%d B)", i, before[0], before[1],
				len(before[2].([]byte)), after[0], after[1], len(after[2].([]byte)))
		}
		if s := after[0].(int); s == http.StatusOK && i >= 2 {
			t.Fatalf("request %d: an unauthorized CONNECT-UDP got 200", i)
		}
	}
}
