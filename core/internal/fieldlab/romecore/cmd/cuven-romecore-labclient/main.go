//go:build fieldlab && linux

// Command cuven-romecore-labclient is the Rome row's product client for romelab (ROME-CLIENT §10, task T1): the
// app's core/mobile Engine on a Cuven Rome session (StartRome), fed from a kernel TUN device the way the tunnel
// extension feeds it from its packet flow (ReadBatch/WriteBatch, the same framing). It runs as root inside the lab's
// client network namespace; nothing here is part of the app.
//
// Signals: SIGUSR1 reports a path change (Engine.NetworkChanged(true, …): the session resumes on a new connection),
// SIGUSR2 checks the connection (Engine.CheckConnection: a PING, a reconnect after 3 s without a PONG). SIGINT or
// SIGTERM stops it. The engine's Stats are written as JSON to -stats every second and at exit.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/mobile"
)

func main() {
	linkFile := flag.String("link", "", "file holding the ROME1: link")
	tunName := flag.String("tun", "flrome0", "TUN device to create")
	addr := flag.String("addr", "10.233.0.2", "the TUN device's address (the device's source address)")
	route := flag.String("route", "", "prefix routed into the TUN device (the origin's inner address)")
	mtu := flag.Int("mtu", 1280, "TUN and engine MTU")
	stats := flag.String("stats", "", "file the engine's Stats are written to (JSON)")
	ready := flag.String("ready", "", "file created once the session is up")
	transport := flag.Int64("transport", 0, "Engine.SetTransportPreference: 0 自动 (Q first), 1 prefer TCP (carrier T first), 2 HTTPS/3 only (Q only)")
	flag.Parse()
	if err := run(*linkFile, *tunName, *addr, *route, *mtu, *transport, *stats, *ready); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-romecore-labclient:", err)
		os.Exit(1)
	}
}

func run(linkFile, tunName, addr, route string, mtu int, transport int64, statsFile, readyFile string) error {
	link, err := os.ReadFile(linkFile)
	if err != nil {
		return err
	}
	src, err := netip.ParseAddr(addr)
	if err != nil {
		return err
	}
	dst, err := netip.ParsePrefix(route)
	if err != nil {
		return fmt.Errorf("-route: %w", err)
	}
	dev, err := tun.CreateTUN(tunName, mtu)
	if err != nil {
		return fmt.Errorf("create tun: %w", err)
	}
	defer dev.Close()
	for _, args := range [][]string{
		{"addr", "add", netip.PrefixFrom(src, src.BitLen()).String(), "dev", tunName},
		{"link", "set", tunName, "mtu", strconv.Itoa(mtu), "up"},
		{"route", "add", dst.String(), "dev", tunName, "src", src.String()},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %v: %v: %s", args, err, out)
		}
	}

	e := mobile.NewEngine()
	if err := e.SetTransportPreference(transport); err != nil {
		return fmt.Errorf("-transport: %w", err)
	}
	start := time.Now()
	if err := e.StartRome(string(trimSpace(link)), int64(mtu), false, false); err != nil {
		e.Stop()
		os.Exit(3) // the protocol failed to connect: the row's failure, not the harness's
	}
	defer e.Stop()
	fmt.Printf("romecore: session up in %v\n", time.Since(start).Round(time.Millisecond))
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte(time.Since(start).String()), 0o644)
	}

	var failed atomic.Value
	go func() { failed.Store(pumpOut(dev, e)) }()
	go func() { failed.Store(pumpIn(dev, e, mtu)) }()

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case s := <-sig:
			switch s {
			case syscall.SIGUSR1:
				fmt.Println("romecore: path change", time.Now().Format(time.RFC3339Nano))
				e.NetworkChanged(true, "fieldlab", 1, 1, 0)
			case syscall.SIGUSR2:
				fmt.Println("romecore: check connection", time.Now().Format(time.RFC3339Nano))
				e.CheckConnection()
			default:
				writeStats(statsFile, e)
				return nil
			}
		case <-tick.C:
			writeStats(statsFile, e)
			if err, _ := failed.Load().(error); err != nil {
				return err
			}
		}
	}
}

// pumpOut moves the engine's packets to the TUN device.
func pumpOut(dev tun.Device, e *mobile.Engine) error {
	for {
		batch, err := e.ReadBatch()
		if err != nil {
			return fmt.Errorf("engine read: %w", err)
		}
		var bufs [][]byte
		for len(batch) >= 2 {
			n := int(binary.BigEndian.Uint16(batch))
			if len(batch) < 2+n {
				return errors.New("engine read: short batch")
			}
			// wireguard-go's TUN writes need head room for a virtio header.
			p := make([]byte, 16+n)
			copy(p[16:], batch[2:2+n])
			bufs = append(bufs, p)
			batch = batch[2+n:]
		}
		if _, err := dev.Write(bufs, 16); err != nil {
			return fmt.Errorf("tun write: %w", err)
		}
	}
}

// pumpIn moves the TUN device's packets into the engine, up to 64 per batch as the extension does.
func pumpIn(dev tun.Device, e *mobile.Engine, mtu int) error {
	n := dev.BatchSize()
	bufs := make([][]byte, n)
	sizes := make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, 16+mtu+64)
	}
	var batch []byte
	for {
		count, err := dev.Read(bufs, sizes, 16)
		if err != nil {
			return fmt.Errorf("tun read: %w", err)
		}
		for i := 0; i < count; i += 64 {
			batch = batch[:0]
			for j := i; j < min(i+64, count); j++ {
				batch = binary.BigEndian.AppendUint16(batch, uint16(sizes[j]))
				batch = append(batch, bufs[j][16:16+sizes[j]]...)
			}
			if err := e.WriteBatch(batch); err != nil {
				return fmt.Errorf("engine write: %w", err)
			}
		}
	}
}

func writeStats(path string, e *mobile.Engine) {
	if path == "" {
		return
	}
	b, err := json.Marshal(e.Stats())
	if err != nil {
		return
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path))
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
