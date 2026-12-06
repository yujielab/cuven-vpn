package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/store"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// The time limits of the helper (§8.3).
const (
	helperReadTimeout = 5 * time.Second
	helperLockWait    = 2 * time.Second
	helperDeadline    = 15 * time.Second
	helperFrame       = 4096
)

// helperEnv is what one helper connection depends on.
type helperEnv struct {
	paths store.Paths
	wg    store.WireGuard
	now   func() time.Time
	// allowUID reports whether a peer uid may use the helper.
	allowUID func(uid uint32) bool
	// journal receives one line per request: names and counts only.
	journal io.Writer
}

// runEnrollHelper serves one connection of the socket-activated enrollment
// helper on stdin and stdout (-enroll-helper, §8.3).
func runEnrollHelper() error {
	// The journal adds the time. Errors that end the helper are logged at err (sd-daemon prefix), so they pass the
	// LogLevelMax=notice drop-in that --peer-scrub installs.
	log.SetFlags(0)
	log.SetPrefix(journalError)
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("-enroll-helper: standard input is not a socket; systemd starts it from cuven-enroll.socket")
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return errors.New("-enroll-helper: standard input is not a Unix socket")
	}
	paths := store.Paths{}
	return serveHelper(context.Background(), unixConn, helperEnv{
		paths: paths,
		wg:    store.ExecWireGuard(store.FindWireGuard(false)),
		now:   time.Now,
		allowUID: func(uid uint32) bool {
			if uid == 0 {
				return true
			}
			relay, ok := paths.RelayUID()
			return ok && uid == uint32(relay)
		},
		journal: os.Stderr,
	})
}

// serveHelper answers one request on conn. It returns an error, which makes
// the process exit 1, only for a refused peer or an internal failure; every
// refusal of a request is an answer.
func serveHelper(ctx context.Context, conn *net.UnixConn, env helperEnv) error {
	defer conn.Close()
	uid, err := store.PeerUID(conn)
	if err != nil {
		return fmt.Errorf("-enroll-helper: %w", err)
	}
	if !env.allowUID(uid) {
		return fmt.Errorf("-enroll-helper: refused a connection from uid %d", uid)
	}
	ctx, cancel := context.WithTimeout(ctx, helperDeadline)
	defer cancel()
	if err := conn.SetReadDeadline(time.Now().Add(helperReadTimeout)); err != nil {
		return err
	}
	frame, readErr := readHelperFrame(conn)
	defer clear(frame)
	if readErr == nil && bytes.HasPrefix(frame, []byte(pqpsk.HelperFramePrefix)) {
		return servePQ(ctx, conn, env, frame)
	}
	if readErr == nil && string(frame) == pqpsk.RevertAllLine {
		return servePQRevertAll(ctx, conn, env)
	}
	if readErr == nil && string(frame) == pqpsk.PeerScrubLine {
		return servePeerScrub(ctx, conn, env)
	}

	resp := cuvenenroll.HelperResponse{Error: cuvenenroll.ErrBadRequest}
	var info store.EnrollInfo
	if readErr == nil {
		req, err := cuvenenroll.DecodeHelperRequest(frame)
		if err == nil {
			s := store.Open(env.paths, env.wg, env.now)
			if unlock, err := s.Lock(ctx, helperLockWait); err != nil {
				resp.Error = cuvenenroll.ErrBusy
				info.Err = err
			} else {
				resp, info = s.EnrollWithInfo(ctx, req)
				unlock()
			}
			clear(req.X)
		}
	}
	answer, err := cuvenenroll.EncodeHelperResponse(resp)
	if err != nil {
		return errors.New("-enroll-helper: could not encode the answer")
	}
	if err := conn.SetWriteDeadline(time.Now().Add(helperReadTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(answer); err != nil {
		return errors.New("-enroll-helper: could not send the answer")
	}
	line := journalLine(resp, info)
	if !resp.OK {
		line = journalWarning + line
	}
	fmt.Fprintln(env.journal, line)
	return nil
}

// journalWarning and journalError are sd-daemon priority prefixes (SyslogLevelPrefix=yes by default): failures stay
// in the journal under the LogLevelMax=notice drop-in of --peer-scrub, which drops the info-level success lines.
const (
	journalWarning = "<4>"
	journalError   = "<3>"
)

// journalLine describes an answer with names and counts only.
func journalLine(resp cuvenenroll.HelperResponse, info store.EnrollInfo) string {
	switch {
	case resp.OK && resp.New:
		return fmt.Sprintf("device %s joined code %s (%d of %d)", info.Device, info.Code, info.Used, info.Max)
	case resp.OK:
		return fmt.Sprintf("device %s of code %s registered again", info.Device, info.Code)
	}
	line := "enrollment refused: " + string(resp.Error)
	if info.Code != "" {
		line = fmt.Sprintf("enrollment for code %s refused: %s", info.Code, resp.Error)
	}
	if info.Err != nil {
		line += " (" + info.Err.Error() + ")"
	}
	return line
}

// servePQ answers one DESIGN15 I12b rotation or revert request (pqpsk). The journal line names the operation
// and the outcome only.
func servePQ(ctx context.Context, conn *net.UnixConn, env helperEnv, frame []byte) error {
	var ct []byte
	refused := store.PQRefusedFormat
	op := "request"
	if req, ekm, err := pqpsk.DecodeHelperRequest(frame); err == nil {
		op = map[byte]string{pqpsk.OpRotate: "rotation", pqpsk.OpRevert: "revert"}[req.Op]
		s := store.Open(env.paths, env.wg, env.now)
		if refused = s.PQPrecheck(req, ekm); refused != "" {
			// A bad proof never takes the lock or runs wg.
		} else if unlock, err := s.Lock(ctx, helperLockWait); err != nil {
			refused = store.PQRefusedUnavailable
		} else {
			ct, refused = s.PQ(ctx, req, ekm)
			unlock()
		}
		clear(ekm)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(helperReadTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(pqpsk.EncodeHelperResponse(ct, refused)); err != nil {
		return errors.New("-enroll-helper: could not send the answer")
	}
	if refused == "" {
		fmt.Fprintf(env.journal, "post-quantum pre-shared key %s done\n", op)
	} else {
		fmt.Fprintf(env.journal, journalWarning+"post-quantum pre-shared key %s refused: %s\n", op, refused)
	}
	return nil
}

// servePQRevertAll restores every rotated peer's configured key (the relay's startup request when it serves no
// rotations).
func servePQRevertAll(ctx context.Context, conn *net.UnixConn, env helperEnv) error {
	refused, restored := store.PQRefusedUnavailable, 0
	s := store.Open(env.paths, env.wg, env.now)
	if unlock, err := s.Lock(ctx, helperLockWait); err == nil {
		restored, refused = s.PQRevertAll(ctx)
		unlock()
	}
	if err := conn.SetWriteDeadline(time.Now().Add(helperReadTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(pqpsk.EncodeHelperResponse(nil, refused)); err != nil {
		return errors.New("-enroll-helper: could not send the answer")
	}
	if refused == "" {
		if restored > 0 {
			fmt.Fprintf(env.journal, "post-quantum pre-shared keys restored to the configured ones for %d peer(s)\n", restored)
		}
	} else {
		fmt.Fprintf(env.journal, journalWarning+"post-quantum pre-shared key restore refused: %s\n", refused)
	}
	return nil
}

// servePeerScrub clears the kernel's handshake time and transfer counters of every peer without a live session
// (DESIGN19 PRIV-2). It logs nothing on success: a count every few minutes would itself be a record of activity.
func servePeerScrub(ctx context.Context, conn *net.UnixConn, env helperEnv) error {
	refused := store.PQRefusedUnavailable
	s := store.Open(env.paths, env.wg, env.now)
	if unlock, err := s.Lock(ctx, helperLockWait); err == nil {
		if _, err := s.PeerScrub(ctx); err == nil {
			refused = ""
		}
		unlock()
	}
	if err := conn.SetWriteDeadline(time.Now().Add(helperReadTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(pqpsk.EncodeHelperResponse(nil, refused)); err != nil {
		return errors.New("-enroll-helper: could not send the answer")
	}
	if refused != "" {
		fmt.Fprintln(env.journal, journalWarning+"peer scrub failed")
	}
	return nil
}

var errHelperFrame = errors.New("malformed request")

// readHelperFrame reads one line of at most 4096 bytes, "\n" included.
func readHelperFrame(conn net.Conn) ([]byte, error) {
	buffer := make([]byte, helperFrame)
	n := 0
	for {
		read, err := conn.Read(buffer[n:])
		n += read
		if end := bytes.IndexByte(buffer[:n], '\n'); end >= 0 {
			if end != n-1 {
				clear(buffer)
				return nil, errHelperFrame
			}
			return buffer[:n], nil
		}
		if err != nil || n == len(buffer) {
			clear(buffer)
			return nil, errHelperFrame
		}
	}
}
