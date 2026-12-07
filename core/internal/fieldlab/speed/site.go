//go:build fieldlab && advlab && linux

package speed

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// siteConfig is the "site" role: the lab's HTTPS site (TLS 1.3, h2) in the server namespace, standing in for
// REALITY's borrowed site, Trojan's fallback and Hysteria's masquerade upstream (configs/site's -https half), so
// the rivals that need one connect on the speed bridge too. It is harness, not row: the cost cells leave it out.
type siteConfig struct{ Addr, Cert, Key string }

func serveSite(spec string) error {
	var c siteConfig
	if err := json.Unmarshal([]byte(spec), &c); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: c.Addr, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Field lab</title></head><body><h1>Field lab</h1></body></html>\n")
		})}
	return srv.ListenAndServeTLS("", "")
}

// StartSite runs the site role in the bridge's server namespace on addr with cert and key (PEM files).
func StartSite(b *Bridge, addr, cert, key string) (stop func(), err error) {
	spec, _ := json.Marshal(siteConfig{Addr: addr, Cert: cert, Key: key})
	cmd := b.Command(b.ServerNS, self())
	cmd.Env = append(CleanEnv(), roleEnv+"=site", "FIELDLAB_SPEED_SPEC="+string(spec))
	return startAfter(cmd, 500*time.Millisecond)
}
