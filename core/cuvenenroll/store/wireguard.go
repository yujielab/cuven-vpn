package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// InterfaceName is the WireGuard interface of the server.
const InterfaceName = "wg-cuven"

// WireGuard reaches the running interface wg-cuven.
type WireGuard interface {
	// Up reports whether the interface exists. An error means that this
	// could not be decided, and the caller must not take it for down.
	Up(ctx context.Context) (bool, error)
	// SyncConf makes the interface equal to the stripped configuration.
	SyncConf(ctx context.Context, stripped []byte) error
	// AllowedIPs returns the allowed IPs of every peer of the interface.
	AllowedIPs(ctx context.Context) ([]netip.Prefix, error)
	// LatestHandshakes returns the latest handshake of every peer by its
	// public key; the zero time means none.
	LatestHandshakes(ctx context.Context) (map[string]time.Time, error)
}

// wgPaths are where wg is looked for outside tests, never through $PATH.
var wgPaths = []string{"/usr/bin/wg", "/usr/sbin/wg", "/bin/wg", "/sbin/wg"}

// FindWireGuard returns the path of wg: the first of the fixed paths that
// exists or, with usePath (tests only), the one $PATH finds. It returns ""
// when there is none.
func FindWireGuard(usePath bool) string {
	if usePath {
		path, err := exec.LookPath("wg")
		if err != nil {
			return ""
		}
		return path
	}
	for _, path := range wgPaths {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path
		}
	}
	return ""
}

// ExecWireGuard returns a WireGuard that runs wg at path. With an empty path
// the interface is reported down.
func ExecWireGuard(path string) WireGuard { return execWireGuard{path: path} }

type execWireGuard struct{ path string }

var errNoWireGuard = errors.New("wg is not installed")

// command returns a wg command whose standard input is /dev/null and whose
// output streams are discarded unless captured: wg's messages can contain
// keys, so nothing of it reaches a log.
func (w execWireGuard) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, w.path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	return cmd
}

func (w execWireGuard) output(ctx context.Context, args ...string) ([]byte, error) {
	if w.path == "" {
		return nil, errNoWireGuard
	}
	return w.command(ctx, args...).Output()
}

// Up runs "wg show wg-cuven listen-port". The interface is down only when wg
// says so for certain: the interface does not exist ("No such device") or the
// kernel has no WireGuard ("Protocol not supported"). Any other failure, such
// as an expired context or a failed fork, is an error.
func (w execWireGuard) Up(ctx context.Context) (bool, error) {
	if w.path == "" {
		return false, nil
	}
	_, err := w.output(ctx, "show", InterfaceName, "listen-port")
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() == 1 &&
		(bytes.Contains(exit.Stderr, []byte("Unable to access interface: No such device")) ||
			bytes.Contains(exit.Stderr, []byte("Unable to access interface: Protocol not supported"))) {
		return false, nil
	}
	return false, errors.New("wg show failed, so the state of wg-cuven is unknown")
}

// SyncConf runs "wg syncconf wg-cuven /proc/self/fd/3" with the stripped
// configuration on an inherited pipe, written by a goroutine because it can
// exceed the pipe buffer. No key touches the disk.
func (w execWireGuard) SyncConf(ctx context.Context, stripped []byte) error {
	if w.path == "" {
		return errNoWireGuard
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := w.command(ctx, "syncconf", InterfaceName, "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{reader}
	if err := cmd.Start(); err != nil {
		reader.Close()
		writer.Close()
		return err
	}
	reader.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = writer.Write(stripped)
		writer.Close()
	}()
	err = cmd.Wait()
	writer.Close()
	<-done
	if err != nil {
		return errors.New("wg syncconf failed")
	}
	return nil
}

func (w execWireGuard) AllowedIPs(ctx context.Context) ([]netip.Prefix, error) {
	out, err := w.output(ctx, "show", InterfaceName, "allowed-ips")
	if err != nil {
		return nil, errors.New("wg show allowed-ips failed")
	}
	var list []netip.Prefix
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.FieldsFunc(scanner.Text(), func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		for _, field := range fields[min(1, len(fields)):] {
			if prefix, err := netip.ParsePrefix(field); err == nil {
				list = append(list, prefix)
			}
		}
	}
	return list, nil
}

func (w execWireGuard) LatestHandshakes(ctx context.Context) (map[string]time.Time, error) {
	out, err := w.output(ctx, "show", InterfaceName, "latest-handshakes")
	if err != nil {
		return nil, errors.New("wg show latest-handshakes failed")
	}
	handshakes := map[string]time.Time{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		seconds, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		var t time.Time
		if seconds > 0 {
			t = time.Unix(seconds, 0)
		}
		handshakes[fields[0]] = t
	}
	return handshakes, nil
}

var _ PSKSetter = execWireGuard{}

// PresharedKeys runs "wg show wg-cuven preshared-keys". Its output holds keys, so it is parsed in memory only.
func (w execWireGuard) PresharedKeys(ctx context.Context) (map[string][]byte, error) {
	out, err := w.output(ctx, "show", InterfaceName, "preshared-keys")
	defer clear(out)
	if err != nil {
		return nil, errors.New("wg show preshared-keys failed")
	}
	keys := map[string][]byte{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		if fields[1] == "(none)" {
			keys[fields[0]] = nil
			continue
		}
		key, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(key) != 32 {
			continue
		}
		keys[fields[0]] = key
	}
	return keys, nil
}

// RemovePeer runs "wg set wg-cuven peer PEER remove" (DESIGN19 PRIV-2's scrub; a sync adds it back).
func (w execWireGuard) RemovePeer(ctx context.Context, peer string) error {
	if w.path == "" {
		return errNoWireGuard
	}
	if !validKeyText(peer) {
		return errors.New("invalid peer key")
	}
	if err := w.command(ctx, "set", InterfaceName, "peer", peer, "remove").Run(); err != nil {
		return errors.New("wg set failed")
	}
	return nil
}

// SetPresharedKey runs "wg set wg-cuven peer PEER preshared-key /proc/self/fd/3" with the key on an inherited
// pipe, as SyncConf does: no key touches the disk or a command line. A nil key is removed (/dev/null).
func (w execWireGuard) SetPresharedKey(ctx context.Context, peer string, psk []byte) error {
	if w.path == "" {
		return errNoWireGuard
	}
	if !validKeyText(peer) {
		return errors.New("invalid peer key")
	}
	if psk == nil {
		if err := w.command(ctx, "set", InterfaceName, "peer", peer, "preshared-key", "/dev/null").Run(); err != nil {
			return errors.New("wg set failed")
		}
		return nil
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := w.command(ctx, "set", InterfaceName, "peer", peer, "preshared-key", "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{reader}
	if err := cmd.Start(); err != nil {
		reader.Close()
		writer.Close()
		return err
	}
	reader.Close()
	text := []byte(base64.StdEncoding.EncodeToString(psk) + "\n")
	_, _ = writer.Write(text)
	clear(text)
	writer.Close()
	if err := cmd.Wait(); err != nil {
		return errors.New("wg set failed")
	}
	return nil
}
