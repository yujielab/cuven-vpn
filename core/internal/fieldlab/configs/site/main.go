//go:build fieldlab

// Command site is the field lab's local website, run in the server namespace: a plain HTTP target the cells fetch
// through each tunnel (-http), and an HTTPS site with TLS 1.3 and h2 (-https) that stands in for REALITY's borrowed
// site, Trojan's fallback and Hysteria's masquerade upstream. /bytes?n=N returns N bytes for bulk transfers;
// /whoami returns the address a request came from (a cell checks its traffic crossed the tunnel).
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
)

const page = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Field lab</title></head>" +
	"<body><h1>Field lab</h1><p>An ordinary page served for the field lab.</p></body></html>\n"

func main() {
	httpAddr := flag.String("http", "", "plain HTTP listen address")
	httpsAddr := flag.String("https", "", "HTTPS listen address (TLS 1.3, h2)")
	cert := flag.String("cert", "", "certificate (PEM)")
	key := flag.String("key", "", "key (PEM)")
	flag.Parse()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintln(w, host)
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil || n < 0 || n > 1<<30 {
			http.Error(w, "bad n", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		buf := make([]byte, 64<<10)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	errs := make(chan error, 2)
	if *httpAddr != "" {
		go func() { errs <- http.ListenAndServe(*httpAddr, mux) }()
	}
	if *httpsAddr != "" {
		srv := &http.Server{Addr: *httpsAddr, Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
		go func() { errs <- srv.ListenAndServeTLS(*cert, *key) }()
	}
	log.Fatal(<-errs)
}
