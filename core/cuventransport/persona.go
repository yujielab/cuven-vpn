package cuventransport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// The relay's server persona (DESIGN14 P4b, X5): what a prober that completes a handshake sees of the relay's stack
// before any authorization, aligned field by field with a reference web server built on the same stack (Go
// crypto/tls, x/net HTTP/2, quic-go HTTP/3: a Caddy build with the relay's Go version, captured on loopback by the
// personaprobe test and learned from; no Caddy code is used). The reference values are in
// testdata/persona/reference.json; TestServerPersona checks the relay against them.
//
// Aligned: Alt-Svc's max age; TLS 1.2 on the TCP port for the decoy only, with the reference's TLS 1.2 suites (AEAD
// only); the key exchange groups (X25519MLKEM768 first, never removed); the QUIC idle timeout; the static decoy's 404,
// ETag, Vary, canonical-path redirects (also for CONNECT's empty path) and method answers.
//
// Residuals, stated and hidden from probers only by Mirage strict (P3):
//   - the certificate chain's length (P4c pads it, EXP);
//   - QUIC datagrams and H3_DATAGRAM (old clients need them);
//   - QUIC's stream limits (16 and 8 against 100 and 100), HTTP/3's header limit (8 KiB against 16 KiB) and HTTP/2's
//     stream limit (16 against 250): the reference's values would let unauthenticated peers pin several times today's
//     goroutines and header buffers per connection (DESIGN14 P4b's bound), so they stay, except with Cuven Rome on
//     (HTTPS3Options.Rome), which carries one stream per flow and takes the reference's stream limits;
//   - the QUIC receive windows (64/128 KiB against 512/768 KiB), for the same bound;
//   - HTTP/2's announced windows (8 MiB against 1 MiB): authorized carriers need 8 MiB and the standard library's
//     server cannot announce one window and raise it after authorization (h2lite's server will, P5b);
//   - SETTINGS_NO_RFC7540_PRIORITIES, which the standard library's server does not send;
//   - no Server header (`Server: Caddy` would be parroting without full parity);
//   - the TCP idle timeout (60 s against 5 min) and the header read timeout (10 s against 1 min), kept for the
//     unauthenticated bound: an idle or slow prober is closed as soon as today.
//
// Every carrier and route still requires TLS 1.3: a TLS 1.2 connection only ever reaches the decoy.

const (
	// personaAltSvcMaxAge is the reference's Alt-Svc max age (30 days).
	personaAltSvcMaxAge = 30 * 24 * 60 * 60
	// personaQUICIdleTimeout is the reference's QUIC max_idle_timeout. Clients since v0.2.0 announce 30 s themselves
	// (wg/tunnel.go quicIdle), so for them the negotiated value is unchanged with the default -idle-timeout (60 s);
	// with an -idle-timeout below 30 s it rises to 30 s. Older clients (the cuven tag's HTTPS/3 carrier) announce
	// 60 s with a 25 s keepalive, so for them it halves to 30 s: an old-client change. quic-go then sends keepalives
	// every min(25 s, 30 s / 2) = 15 s, so an idle tunnel still holds, but it now survives about 15 s of lost
	// keepalives instead of about 35 s (60 − 25). TestPersonaOldClientsHoldTheTunnel (CUVEN_COMPAT=1) holds both
	// released clients' QUIC parameters idle for 45 s on a clean path.
	personaQUICIdleTimeout = 30 * time.Second
)

// personaCurves are the reference's key exchange groups, in its order.
var personaCurves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

// personaTLS12Suites are the reference's TLS 1.2 cipher suites: ECDHE with AEAD only.
var personaTLS12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// personaAltSvc is the Alt-Svc value that advertises HTTP/3 on port.
func personaAltSvc(port int, persona bool) string {
	if !persona {
		return fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	}
	return fmt.Sprintf(`h3=":%d"; ma=%d`, port, personaAltSvcMaxAge)
}

// personaTLS applies the persona's TLS settings to a server configuration. tls12 allows TLS 1.2 (the TCP port);
// otherwise the configuration keeps its own minimum.
func personaTLS(config *tls.Config, tls12 bool) {
	config.CurvePreferences = personaCurves
	config.CipherSuites = personaTLS12Suites
	if tls12 {
		config.MinVersion = tls.VersionTLS12
	}
}

// personaStatic serves the files of fsys as the reference's file server does, in its order: an empty 404 for anything
// missing; a directory's index.html; a 308 to the canonical path (a slash added for a directory, also for CONNECT's
// empty path, removed for a file); Vary: Accept-Encoding; 405 with Allow for methods other than GET and HEAD; an ETag
// of the modification time in nanoseconds and the size in base 36, and Last-Modified, only for a useful modification
// time (not 0 or 1 s after the epoch); a Content-Type only from the file's extension, never sniffed. Conditional and
// range requests are http.ServeContent's.
func personaStatic(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean("/" + r.URL.Path)
		file, info, err := openStatic(fsys, strings.TrimPrefix(name, "/"))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		directory := info.IsDir()
		if directory {
			file.Close()
			file, info, err = openStatic(fsys, strings.TrimPrefix(path.Join(name, "index.html"), "/"))
			if err != nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if info.IsDir() {
				file.Close()
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		defer file.Close()
		slash := strings.HasSuffix(r.URL.Path, "/")
		switch {
		case directory && !slash:
			redirectCanonical(w, r, strings.TrimSuffix(name, "/")+"/")
			return
		case !directory && slash:
			redirectCanonical(w, r, name)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Add("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		seeker, ok := file.(io.ReadSeeker)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		modTime := info.ModTime()
		if unix := modTime.Unix(); unix == 0 || unix == 1 {
			modTime = time.Time{}
		} else {
			w.Header().Set("Etag", `"`+strconv.FormatInt(modTime.UnixNano(), 36)+"-"+strconv.FormatInt(info.Size(), 36)+`"`)
		}
		if kind := mime.TypeByExtension(path.Ext(info.Name())); kind != "" {
			w.Header().Set("Content-Type", kind)
		} else {
			w.Header()["Content-Type"] = nil // never sniffed
		}
		http.ServeContent(w, r, info.Name(), modTime, seeker)
	})
}

// redirectCanonical answers with a 308 to target, keeping the query.
func redirectCanonical(w http.ResponseWriter, r *http.Request, target string) {
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusPermanentRedirect)
}

var errStaticMissing = errors.New("missing")

func openStatic(fsys fs.FS, name string) (fs.File, fs.FileInfo, error) {
	if name == "" {
		name = "."
	}
	file, err := fsys.Open(name)
	if err != nil {
		return nil, nil, errStaticMissing
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, errStaticMissing
	}
	return file, info, nil
}
