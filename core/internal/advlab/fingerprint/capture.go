//go:build advlab

package fingerprint

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Recorder is a loopback UDP listener that never answers: it records each client's datagrams, in arrival order, so
// a client's first flight (and its retransmissions) can be read back. It is for loopback captures only.
type Recorder struct {
	conn *net.UDPConn
	mu   sync.Mutex
	by   map[string][][]byte
	keys []string
	done chan struct{}
}

// maxRecorded bounds the datagrams kept per client.
const maxRecorded = 16

// NewRecorder listens on 127.0.0.1 on a random port.
func NewRecorder() (*Recorder, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	r := &Recorder{conn: conn, by: map[string][][]byte{}, done: make(chan struct{})}
	go r.run()
	return r, nil
}

func (r *Recorder) run() {
	defer close(r.done)
	buf := make([]byte, 65535)
	for {
		n, from, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := from.String()
		r.mu.Lock()
		if _, ok := r.by[key]; !ok {
			r.keys = append(r.keys, key)
		}
		if len(r.by[key]) < maxRecorded {
			r.by[key] = append(r.by[key], append([]byte(nil), buf[:n]...))
		}
		r.mu.Unlock()
	}
}

// Addr is the listening address.
func (r *Recorder) Addr() *net.UDPAddr { return r.conn.LocalAddr().(*net.UDPAddr) }

// Clients returns each client's datagrams, clients in order of first arrival.
func (r *Recorder) Clients() [][][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][][]byte, 0, len(r.keys))
	for _, k := range r.keys {
		out = append(out, r.by[k])
	}
	return out
}

// Wait waits until some client's datagrams hold a whole first flight, or the context ends.
func (r *Recorder) Wait(ctx context.Context) (*Flight, [][]byte, error) {
	for {
		for _, c := range r.Clients() {
			if f, err := ParseFlight(c); err == nil {
				return f, c[:len(f.Datagrams)], nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Close stops the listener.
func (r *Recorder) Close() error {
	err := r.conn.Close()
	<-r.done
	return err
}

// ChromiumBinary is where the container's Chromium (Chrome for Testing, not branded Chrome) is installed; the
// environment variable CUVEN_CHROMIUM overrides it.
func ChromiumBinary() string {
	if b := os.Getenv("CUVEN_CHROMIUM"); b != "" {
		return b
	}
	return "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome"
}

// ChromiumVersion returns the binary's version line, e.g. "Chromium 158.0.8127.36" (the vendor's product name
// is replaced: captures are labelled Chromium, never Chrome).
func ChromiumVersion(binary string) (string, error) {
	out, err := exec.Command(binary, "--version").Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", errors.New("fingerprint: no version")
	}
	v := fields[len(fields)-1]
	return "Chromium " + v, nil
}

// CaptureName is the reserved name every capture visits (DESIGN14 P0's capture rules).
const CaptureName = "relay.test"

// CaptureChromiumQUIC runs Chromium headless with a fresh profile once, forcing QUIC to https://relay.test/ mapped
// to the recorder, and returns its first flight. Nothing leaves loopback.
func CaptureChromiumQUIC(ctx context.Context, binary string) ([][]byte, error) {
	r, err := NewRecorder()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	profile, err := os.MkdirTemp("", "cuven-capture-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(profile)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	port := strconv.Itoa(r.Addr().Port)
	cmd := exec.CommandContext(ctx, binary,
		"--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-background-networking",
		"--disable-component-update", "--disable-sync", "--disable-features=OptimizationHints,MediaRouter",
		"--user-data-dir="+profile, "--enable-quic", "--no-proxy-server",
		"--origin-to-force-quic-on="+CaptureName+":443",
		// relay.test goes to the recorder; every other name resolves to nothing.
		"--host-resolver-rules=MAP "+CaptureName+":443 127.0.0.1:"+port+", MAP * ~NOTFOUND",
		"--disable-domain-reliability", "--disable-client-side-phishing-detection", "--no-pings",
		"https://"+CaptureName+"/")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	// Loopback only: no proxy, whatever the environment says. Chromium's
	// temporary files go into the profile, removed after the run.
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !strings.HasSuffix(strings.ToLower(k), "_proxy") && k != "TMPDIR" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "TMPDIR="+profile)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	_, datagrams, err := r.Wait(ctx)
	if err != nil {
		return nil, errors.New("fingerprint: Chromium sent no whole first flight")
	}
	return datagrams, nil
}

// CaptureFile is the committed form of a capture set: JSON lines, one connection's first-flight datagrams (hex)
// per line, after a header line naming the client.
type CaptureFile struct {
	Client string `json:"client"` // e.g. "Chromium 158.0.8127.36"
	Name   string `json:"name"`   // the visited name (always relay.test)
	Note   string `json:"note"`
}

// WriteCaptures writes flights as JSON lines: the header, then one flight per line.
func WriteCaptures(w io.Writer, client, note string, flights [][][]byte) error {
	enc := json.NewEncoder(w)
	if err := enc.Encode(CaptureFile{Client: client, Name: CaptureName, Note: note}); err != nil {
		return err
	}
	for _, f := range flights {
		line := make([]string, len(f))
		for i, d := range f {
			line[i] = hex.EncodeToString(d)
		}
		if err := enc.Encode(line); err != nil {
			return err
		}
	}
	return nil
}

// ReadCaptures reads what WriteCaptures wrote.
func ReadCaptures(r io.Reader) (CaptureFile, [][][]byte, error) {
	dec := json.NewDecoder(r)
	var h CaptureFile
	if err := dec.Decode(&h); err != nil {
		return h, nil, err
	}
	var flights [][][]byte
	for dec.More() {
		var line []string
		if err := dec.Decode(&line); err != nil {
			return h, nil, err
		}
		f := make([][]byte, len(line))
		for i, s := range line {
			d, err := hex.DecodeString(s)
			if err != nil {
				return h, nil, err
			}
			f[i] = d
		}
		flights = append(flights, f)
	}
	return h, flights, nil
}
