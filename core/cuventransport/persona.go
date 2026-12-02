package cuventransport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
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
// only); the key exchange groups (X25519MLKEM768 first, never removed); the QUIC idle timeout and stream limits; the
// HTTP/3 header limit; the static decoy's 404, ETag, Vary and directory redirects.
//
// Residuals, stated and hidden from probers only by Mirage strict (P3): the certificate chain's length (P4c pads it,
// EXP); QUIC datagrams and H3_DATAGRAM (old clients need them); the QUIC and HTTP/2 receive windows and HTTP/2's
// stream limit, which stay at today's values because announcing the reference's would raise what unauthenticated
// peers may make the relay hold (the h2lite server's announce-then-raise lifts them, P5b); SETTINGS_NO_RFC7540_PRIORITIES,
// which the standard library's HTTP/2 server cannot send; and no Server header (`Server: Caddy` would be parroting
// without full parity).
//
// Every carrier and route still requires TLS 1.3: a TLS 1.2 connection only ever reaches the decoy.

const (
	// personaAltSvcMaxAge is the reference's Alt-Svc max age (30 days).
	personaAltSvcMaxAge = 30 * 24 * 60 * 60
	// personaQUICIdleTimeout is the reference's QUIC max_idle_timeout. Cuven clients announce 30 s themselves
	// (wg/tunnel.go quicIdle), so the negotiated value does not change for them.
	personaQUICIdleTimeout = 30 * time.Second
	// personaQUICStreams is the reference's initial_max_streams_bidi and _uni.
	personaQUICStreams = 100
	// personaH3HeaderBytes is the reference's SETTINGS_MAX_FIELD_SECTION_SIZE.
	personaH3HeaderBytes = 16 << 10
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

// personaStatic serves the files of fsys as the reference's file server does: GET and HEAD only (405 with Allow and
// Vary otherwise), an empty 404 for anything missing, a 308 to the slash form of a directory, a directory's
// index.html, and an ETag of the modification time in nanoseconds and the size, both in base 36. Conditional and
// range requests are http.ServeContent's.
func personaStatic(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.Header().Set("Vary", "Accept-Encoding")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := path.Clean("/" + r.URL.Path)
		file, info, err := openStatic(fsys, strings.TrimPrefix(name, "/"))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		defer file.Close()
		if info.IsDir() {
			if !strings.HasSuffix(r.URL.Path, "/") {
				target := name + "/"
				if name == "/" {
					target = "/"
				}
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, target, http.StatusPermanentRedirect)
				return
			}
			file.Close()
			if file, info, err = openStatic(fsys, strings.TrimPrefix(path.Join(name, "index.html"), "/")); err != nil ||
				info.IsDir() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			defer file.Close()
		}
		seeker, ok := file.(interface {
			fs.File
			Seek(int64, int) (int64, error)
			Read([]byte) (int, error)
		})
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Etag", `"`+strconv.FormatInt(info.ModTime().UnixNano(), 36)+"-"+strconv.FormatInt(info.Size(), 36)+`"`)
		w.Header().Set("Vary", "Accept-Encoding")
		http.ServeContent(w, r, info.Name(), info.ModTime(), seeker)
	})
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
