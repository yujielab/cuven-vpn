package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// fakeWGScript is a wg whose interface wg-cuven is the stripped
// configuration in $FAKEWG_STATE. With $FAKEWG_DOWN it answers like wg for a
// missing interface with that reason. With $FAKEWG_HANG, the first syncconf
// applies the configuration and then hangs, like a wg that the kernel already
// obeyed when its deadline passed.
const fakeWGScript = `#!/bin/sh
state=$FAKEWG_STATE
case "$1 $3" in
"show listen-port")
	if [ -n "$FAKEWG_DOWN" ]; then
		echo "Unable to access interface: $FAKEWG_DOWN" >&2
		exit 1
	fi
	exit 0 ;;
"show allowed-ips")
	[ -f "$state" ] || exit 0
	awk '/^PublicKey/ { k = $3 } /^AllowedIPs/ { sub(/^AllowedIPs = /, ""); gsub(/, /, " "); print k "\t" $0 }' "$state"
	exit 0 ;;
"show latest-handshakes")
	[ -f "$state" ] || exit 0
	awk '/^PublicKey/ { print $3 "\t0" }' "$state"
	exit 0 ;;
"show preshared-keys")
	[ -f "$state.psk" ] && cat "$state.psk"
	exit 0 ;;
esac
if [ "$1 $2 $3 $5" = "set wg-cuven peer preshared-key" ]; then
	# Records "PEER KEY" lines; the key comes from the pipe or /dev/null.
	key=$(cat "$6")
	[ -n "$key" ] || key="(none)"
	printf '%s\t%s\n' "$4" "$key" >>"$state.psk"
	echo "$*" >>"$state.args"
	exit 0
fi
if [ "$1" = syncconf ]; then
	cat /proc/self/fd/3 >"$state.new" && mv "$state.new" "$state" || exit 1
	if [ -n "$FAKEWG_HANG" ] && [ ! -e "$state.hung" ]; then
		: >"$state.hung"
		exec sleep 30
	fi
	exit 0
fi
exit 1
`

// scriptWG installs the fake wg and returns it with the file that holds its
// interface.
func scriptWG(t *testing.T) (WireGuard, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("wg syncconf reads the configuration from /proc/self/fd/3")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "wg")
	if err := os.WriteFile(path, []byte(fakeWGScript), 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "interface")
	t.Setenv("FAKEWG_STATE", state)
	t.Setenv("FAKEWG_DOWN", "")
	t.Setenv("FAKEWG_HANG", "")
	return ExecWireGuard(path), state
}

// TestExecWireGuardPresharedKeys: keys go through a pipe, never on the command line, and are read back.
func TestExecWireGuardPresharedKeys(t *testing.T) {
	wg, state := scriptWG(t)
	setter := wg.(PSKSetter)
	peer := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	key := bytes.Repeat([]byte{7}, 32)
	if err := setter.SetPresharedKey(context.Background(), peer, key); err != nil {
		t.Fatal(err)
	}
	keys, err := setter.PresharedKeys(context.Background())
	if err != nil || !bytes.Equal(keys[peer], key) {
		t.Fatalf("read back %v, %v", keys, err)
	}
	args, _ := os.ReadFile(state + ".args")
	if !bytes.Contains(args, []byte("/proc/self/fd/3")) || bytes.Contains(args, []byte("BwcH")) {
		t.Fatalf("wg set arguments %q", args)
	}
	if err := setter.SetPresharedKey(context.Background(), "not a key", key); err == nil {
		t.Fatal("an invalid peer was passed to wg")
	}
}

// Only wg's definite answers make the interface down; a failed wg run is an
// error, never "down".
func TestExecWireGuardUp(t *testing.T) {
	wg, _ := scriptWG(t)
	if up, err := wg.Up(context.Background()); !up || err != nil {
		t.Fatalf("running interface: %v %v", up, err)
	}
	for _, reason := range []string{"No such device", "Protocol not supported"} {
		t.Setenv("FAKEWG_DOWN", reason)
		if up, err := wg.Up(context.Background()); up || err != nil {
			t.Fatalf("%s: %v %v, want down", reason, up, err)
		}
	}
	t.Setenv("FAKEWG_DOWN", "Operation not permitted")
	if up, err := wg.Up(context.Background()); up || err == nil {
		t.Fatalf("a refused wg was taken for %v %v", up, err)
	}
	t.Setenv("FAKEWG_DOWN", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if up, err := wg.Up(ctx); up || err == nil {
		t.Fatalf("a cancelled context gave %v %v", up, err)
	}
	if up, err := ExecWireGuard(filepath.Join(t.TempDir(), "none")).Up(context.Background()); up || err == nil {
		t.Fatalf("a wg that does not start gave %v %v", up, err)
	}
	if up, err := ExecWireGuard("").Up(context.Background()); up || err != nil {
		t.Fatalf("no wg: %v %v", up, err)
	}
}

// The deadline of an enrollment passes while wg syncconf runs, after the
// kernel took the new peer: the rollback restores the files and also takes
// the peer off the interface, on a context of its own.
func TestRollbackResyncsAfterDeadline(t *testing.T) {
	f := newFixture(t)
	wg, state := scriptWG(t)
	f.s.wg = wg
	t.Setenv("FAKEWG_HANG", "1")
	before := f.snapshot()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			if _, err := os.Stat(state + ".hung"); err == nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	req, _ := f.request(newDevice(t), "family")
	if resp, _ := f.s.EnrollWithInfo(ctx, req); resp.Error != cuvenenroll.ErrServerError {
		t.Fatalf("got %+v", resp)
	}
	f.sameFiles(before, "rollback")
	kernel, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kernel, stripConf([]byte(f.read(relConf)))) || bytes.Contains(kernel, []byte("[Peer]")) {
		t.Fatalf("the interface keeps the rolled back peer:\n%s", kernel)
	}
}

// A deadline that passes before the configuration is applied fails the
// change: it is neither committed without the interface nor answered OK.
func TestChangeNotCommittedAfterDeadline(t *testing.T) {
	f := newFixture(t)
	wg, state := scriptWG(t)
	f.s.wg = wg
	before := f.snapshot()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.s.fault = func(step string) error {
		if step == "apply" {
			cancel() // For example after slow fsyncs.
		}
		return nil
	}
	req, _ := f.request(newDevice(t), "family")
	if resp, _ := f.s.EnrollWithInfo(ctx, req); resp.OK || resp.Error != cuvenenroll.ErrServerError {
		t.Fatalf("got %+v", resp)
	}
	f.sameFiles(before, "deadline before apply")
	if kernel, err := os.ReadFile(state); err == nil && bytes.Contains(kernel, []byte("[Peer]")) {
		t.Fatalf("the interface has the peer of a failed change:\n%s", kernel)
	}

	// The same with a WireGuard that ignores the context: the change is
	// rolled back before its commit.
	f.s.wg = f.wg
	f.s.fault = nil
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	f.s.fault = func(step string) error {
		if step == "apply" {
			cancel()
		}
		return nil
	}
	if resp, _ := f.s.EnrollWithInfo(ctx, req); resp.OK || resp.Error != cuvenenroll.ErrServerError {
		t.Fatalf("got %+v", resp)
	}
	f.sameFiles(before, "deadline before commit")
	if len(f.wg.peers) != 0 {
		t.Fatal("the interface keeps the peer of a change that was not committed")
	}
}
