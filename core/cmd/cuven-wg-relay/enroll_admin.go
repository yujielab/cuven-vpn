package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll/store"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// adminLockWait bounds the wait for the lock when no -lock-fd is given, as
// at boot (the wg-quick drop-in runs "recover").
const adminLockWait = 30 * time.Second

// adminEnv is what an admin operation depends on.
type adminEnv struct {
	root   string
	lockFD int
	wg     store.WireGuard // nil: wg from the fixed paths, or $PATH under -root
	now    func() time.Time
}

// runEnrollAdmin runs one admin operation for cuvenctl (-enroll-admin, §10.2).
// args holds the operation, its flags and its operand.
func runEnrollAdmin(opts adminOptions, args []string, stdout, stderr io.Writer) error {
	err := enrollAdmin(context.Background(), adminEnv{root: opts.root, lockFD: opts.lockFD}, args, stdout, stderr)
	if err != nil {
		// main reports the error with log.Fatal: give it cuvenctl's format.
		log.SetFlags(0)
		log.SetPrefix("error: ")
	}
	return err
}

const adminOps = "recover, code-add, code-show, code-open, code-close, code-revoke, device-revoke, code-list, list or counts"

// serverFlags are the flags that describe the server in a code's payload.
type serverFlags struct {
	host, serverName, pin, romeLinkFile string
	port                                int
	altHosts                            stringList
}

func (f *serverFlags) register(flags *flag.FlagSet) {
	flags.StringVar(&f.host, "host", "", "the relay's numeric IP address")
	flags.Var(&f.altHosts, "alt-host", "an additional numeric relay address for multi-address failover, embedded as \"ha\" (repeatable, at most two)")
	flags.IntVar(&f.port, "port", 443, "the relay's port")
	flags.StringVar(&f.serverName, "sni", "", "the certificate's DNS name")
	flags.StringVar(&f.pin, "pin", "", "the certificate's SHA-256 pin")
	flags.StringVar(&f.romeLinkFile, "rome-link-file", "",
		"a file holding the ROME1: link of the code's Rome user, embedded in the code as \"r\" (2-in-1)")
}

// server returns the server description; with -rome-link-file it reads the
// link (one line, at most rome.MaxLinkLength bytes). The payload encoder
// validates the link.
func (f *serverFlags) server() (store.Server, error) {
	s := store.Server{Host: f.host, HostAlternates: f.altHosts, Port: f.port, ServerName: f.serverName, Pin: f.pin}
	if f.romeLinkFile == "" {
		return s, nil
	}
	data, err := os.ReadFile(f.romeLinkFile)
	if err != nil {
		return s, errors.New("cannot read the -rome-link-file")
	}
	defer clear(data)
	text, _ := strings.CutSuffix(string(data), "\n")
	if len(text) > rome.MaxLinkLength || !strings.HasPrefix(text, rome.LinkPrefix) || strings.ContainsAny(text, "\r\n") {
		return s, errors.New("the -rome-link-file does not hold one ROME1: link")
	}
	s.RomeLink = text
	return s, nil
}

// enrollAdmin parses and runs one operation. User messages go to stderr.
func enrollAdmin(ctx context.Context, env adminEnv, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("-enroll-admin requires an operation: " + adminOps)
	}
	op := args[0]
	flags := flag.NewFlagSet("cuven-wg-relay -enroll-admin "+op, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var server serverFlags
	var limit int
	var expires string
	var devices, reuseSlot, closeCode bool
	operand := true
	switch op {
	case "recover", "code-list", "list", "counts":
		operand = false
	case "code-add":
		server.register(flags)
		flags.IntVar(&limit, "max", store.DefaultMax, "the most devices the code adds (1 to 253)")
		flags.StringVar(&expires, "expires", store.DefaultExpires, "how long new devices can join: 1h to 8760h, 1d to 365d or never")
	case "code-show":
		server.register(flags)
	case "code-open":
		flags.IntVar(&limit, "max", -1, "a new device limit (default: keep)")
		flags.StringVar(&expires, "expires", "", "a new window from now (default: keep)")
	case "code-close":
	case "code-revoke":
		flags.BoolVar(&devices, "devices", false, "also revoke the code's devices")
	case "device-revoke":
		flags.BoolVar(&reuseSlot, "reuse-slot", false, "give the device's place back to its code")
		flags.BoolVar(&closeCode, "close-code", false, "also close the device's code")
	default:
		return fmt.Errorf("unknown -enroll-admin operation %q; use %s", op, adminOps)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%s: invalid flags", op)
	}
	name := ""
	switch {
	case operand && flags.NArg() != 1:
		return fmt.Errorf("%s takes one NAME after its flags", op)
	case !operand && flags.NArg() != 0:
		return fmt.Errorf("%s takes no arguments", op)
	case operand:
		name = flags.Arg(0)
	}
	if op == "code-open" && limit < -1 {
		limit = 0 // refused below with the allowed range
	}

	wg := env.wg
	if wg == nil {
		wg = store.ExecWireGuard(store.FindWireGuard(env.root != ""))
	}
	paths := store.Paths{Root: env.root}
	s := store.Open(paths, wg, env.now)
	if env.lockFD >= 0 {
		if err := s.CheckLockFD(env.lockFD); err != nil {
			return err
		}
	} else {
		if _, err := os.Stat(filepath.Dir(paths.Lock())); op == "recover" && errors.Is(err, fs.ErrNotExist) {
			// Nothing is installed, so nothing can be interrupted.
			return nil
		}
		unlock, err := s.Lock(ctx, adminLockWait)
		if err != nil {
			return err
		}
		defer unlock()
	}

	switch op {
	case "recover":
		recovered, err := s.Recover(ctx)
		if err == nil && recovered {
			fmt.Fprintln(stderr, "recovered an interrupted change")
		}
		return err
	case "code-add", "code-show":
		var payload string
		var info store.CodeInfo
		described, err := server.server()
		if err != nil {
			return err
		}
		if op == "code-add" {
			payload, info, err = s.CodeAdd(ctx, name, described, limit, expires)
		} else {
			payload, info, err = s.CodeShow(ctx, name, described)
		}
		if err != nil {
			return err
		}
		fmt.Fprint(stderr, store.DescribeCode(info))
		_, err = fmt.Fprintln(stdout, payload)
		return err
	case "code-open":
		info, err := s.CodeOpen(ctx, name, limit, expires)
		if err != nil {
			return err
		}
		window := "until " + store.FormatUntil(info.Until)
		if info.Until.IsZero() {
			window = "until the code is closed"
		}
		fmt.Fprintf(stderr, "Code %s is %s: %d of %d devices; new devices can join %s.\n", name, info.State, info.Used, info.Max, window)
		return nil
	case "code-close":
		info, err := s.CodeClose(ctx, name)
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Code %s is closed: no new device can join, and its %d device(s) keep working. Reopen it with: cuvenctl code open %s\n",
			name, len(info.Devices), name)
		return nil
	case "code-revoke":
		_, err := s.CodeRevoke(ctx, name, devices)
		return err
	case "device-revoke":
		_, err := s.DeviceRevoke(ctx, name, reuseSlot, closeCode)
		return err
	case "code-list":
		return s.CodeList(ctx, stdout)
	case "list":
		return s.List(ctx, stdout, stderr)
	case "counts":
		counts, err := s.Counts(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "clients=%d devices=%d codes=%d open=%d relay-keys=%d\n",
			counts.Clients, counts.Devices, counts.Codes, counts.Open, counts.RelayKeys)
		return err
	}
	return nil
}
