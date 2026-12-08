package romecpu

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// tunReader reads the device's packets from the socket pair as a TUN read loop does: blocking for the first, then
// what else is queued, up to 64, in one wakeup.
type tunReader struct {
	raw  syscall.RawConn
	bufs [64][2048]byte
}

func newTunReader(c *net.UnixConn) *tunReader {
	raw, _ := c.SyscallConn()
	return &tunReader{raw: raw}
}

// read returns up to 64 packets (views into r's buffers, valid until the next read).
func (r *tunReader) read(packets [][]byte) ([][]byte, error) {
	packets = packets[:0]
	var rerr error
	err := r.raw.Read(func(fd uintptr) bool {
		for len(packets) < len(r.bufs) {
			n, _, err := syscall.Recvfrom(int(fd), r.bufs[len(packets)][:], syscall.MSG_DONTWAIT)
			if err != nil {
				if err != syscall.EAGAIN {
					rerr = err
				}
				break
			}
			packets = append(packets, r.bufs[len(packets)][:n])
		}
		return len(packets) > 0 || rerr != nil
	})
	if err == nil {
		err = rerr
	}
	return packets, err
}

// wireTunnel connects a tunnel to the socket pair: the TUN read loop and write loop.
func wireTunnel(t testing.TB, ch *child, tun *tunnel.Tunnel) {
	inClient(func(ctx context.Context) {
		go func() {
			r := newTunReader(ch.tun)
			var packets [][]byte
			for {
				var err error
				if packets, err = r.read(packets); err != nil {
					return
				}
				for _, p := range packets {
					if tun.WritePacket(p) != nil {
						return
					}
				}
			}
		}()
		go func() {
			for {
				p, err := tun.ReadPacket(context.Background())
				if err != nil {
					return
				}
				if _, err := ch.tun.Write(p); err != nil {
					return
				}
			}
		}()
	})
}

// wireEngine connects an engine to the socket pair as cuven-romecore-labclient's pumpIn and pumpOut do.
func wireEngine(t testing.TB, ch *child, e *mobile.Engine) {
	inClient(func(ctx context.Context) {
		go func() {
			r := newTunReader(ch.tun)
			var packets [][]byte
			var batch []byte
			for {
				var err error
				if packets, err = r.read(packets); err != nil {
					return
				}
				batch = batch[:0]
				for _, p := range packets {
					batch = binary.BigEndian.AppendUint16(batch, uint16(len(p)))
					batch = append(batch, p...)
				}
				if e.WriteBatch(batch) != nil {
					return
				}
			}
		}()
		go func() {
			for {
				batch, err := e.ReadBatch()
				if err != nil {
					return
				}
				for len(batch) >= 2 {
					n := int(binary.BigEndian.Uint16(batch))
					if _, err := ch.tun.Write(batch[2 : 2+n]); err != nil {
						return
					}
					batch = batch[2+n:]
				}
			}
		}()
	})
}

// forward serves a kernel TCP forwarder in the client process (the shape of cuven-rome-labclient's and hysteria's
// SOCKS5 clients, less the SOCKS handshake): each connection is copied both ways to a connection open gives. The
// child's transfers then come over kernel TCP to it.
func forward(t testing.TB, ch *child, open func(ctx context.Context) (net.Conn, error)) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch.via = ln.Addr().String()
	inClient(func(ctx context.Context) {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					up, err := open(ctx)
					if err != nil {
						return
					}
					defer up.Close()
					done := make(chan struct{})
					go func() {
						_, _ = io.Copy(c, up)
						_ = c.(*net.TCPConn).CloseWrite()
						close(done)
					}()
					_, _ = io.Copy(up, c)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					<-done
				}()
			}
		}()
	})
}

// splitShapes are the client shapes of a split measurement; each wires the client process to ch.
var splitShapes = []struct {
	name string
	wire func(t testing.TB, ch *child)
}{
	{"tunnel", func(t testing.TB, ch *child) {
		s := startSession(t, ch.link)
		wireTunnel(t, ch, openTunnel(t, s.Relay()))
	}},
	{"engine", func(t testing.TB, ch *child) {
		text, err := ch.link.link.Encode()
		if err != nil {
			t.Fatal(err)
		}
		e := mobile.NewEngine()
		if err := e.SetTransportPreference(2); err != nil {
			t.Fatal(err)
		}
		inClient(func(context.Context) { err = e.StartRome(text, 1280, false, false) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.Stop)
		wireEngine(t, ch, e)
	}},
	{"socks", func(t testing.TB, ch *child) {
		s := startSession(t, ch.link)
		forward(t, ch, func(ctx context.Context) (net.Conn, error) { return s.OpenTCP(ctx, ch.origin.String()) })
	}},
	{"socks-floor", func(t testing.TB, ch *child) {
		var d net.Dialer
		forward(t, ch, func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", ch.origin.String()) })
	}},
	{"floor", func(t testing.TB, ch *child) {
		var d net.Dialer
		wireTunnel(t, ch, openTunnel(t, tunnel.Relay{
			OpenTCP: func(ctx context.Context, address string) (net.Conn, error) { return d.DialContext(ctx, "tcp", address) },
			OpenUDP: func() (tunnel.UDPSession, error) { return nil, net.ErrClosed },
		}))
	}},
}

// TestSplitCarry: every split shape carries a small transfer both ways through the child.
func TestSplitCarry(t *testing.T) {
	for _, shape := range splitShapes {
		t.Run(shape.name, func(t *testing.T) {
			ch := startChild(t, 0)
			shape.wire(t, ch)
			for _, op := range []byte{opDownload, opUpload} {
				if err := ch.transfer(op, 2<<20, 0); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestClientCPU is the split measurement (CUVEN_ROMECPU=1, with CUVEN_ROMECPU_MB, CUVEN_ROMECPU_MBIT,
// CUVEN_ROMECPU_MODES and CUVEN_ROMECPU_DIR as for TestCPUPerGB): the client process's own CPU-seconds per GB, for
// each shape and direction. GOMAXPROCS of the test sets the client's; the child keeps the default. CUVEN_ROME_EXP
// names the client's Rome experiment switches (core/rome/exp). With CUVEN_ROMECPU_DIR the client process's CPU
// profile of each transfer is written there.
func TestClientCPU(t *testing.T) {
	if os.Getenv("CUVEN_ROMECPU") == "" {
		t.Skip("set CUVEN_ROMECPU=1 to measure")
	}
	mb := int64(256)
	if v, err := strconv.ParseInt(os.Getenv("CUVEN_ROMECPU_MB"), 10, 64); err == nil && v > 0 {
		mb = v
	}
	rate, _ := strconv.ParseInt(os.Getenv("CUVEN_ROMECPU_MBIT"), 10, 64)
	rate *= 1e6
	only := map[string]bool{}
	for _, name := range filepathSplit(os.Getenv("CUVEN_ROMECPU_MODES")) {
		only[name] = true
	}
	exp.Set(os.Getenv("CUVEN_ROME_EXP"))
	t.Cleanup(func() { exp.Set("") })
	dir := os.Getenv("CUVEN_ROMECPU_DIR")
	size := mb << 20
	for _, shape := range splitShapes {
		if len(only) > 0 && !only[shape.name] {
			continue
		}
		t.Run(shape.name, func(t *testing.T) {
			ch := startChild(t, 0)
			shape.wire(t, ch)
			for _, op := range []byte{opDownload, opUpload} {
				if err := ch.transfer(op, 16<<20, 0); err != nil { // warm up
					t.Fatal(err)
				}
				var prof *os.File
				if dir != "" {
					var err error
					if prof, err = os.Create(filepath.Join(dir, fmt.Sprintf("client-%s-%c.pprof", shape.name, op))); err != nil {
						t.Fatal(err)
					}
					if err := pprof.StartCPUProfile(prof); err != nil {
						t.Fatal(err)
					}
				}
				cpu0, start := cpuTime(), time.Now()
				err := ch.transfer(op, size, rate)
				cpu, wall := cpuTime()-cpu0, time.Since(start)
				if prof != nil {
					pprof.StopCPUProfile()
					prof.Close()
				}
				if err != nil {
					t.Fatal(err)
				}
				gb := float64(size) / 1e9
				t.Logf("%s-%c client %.2f CPU-s/GB (%.0f%% of a core), %.0f Mbit/s", shape.name, op,
					cpu.Seconds()/gb, 100*cpu.Seconds()/wall.Seconds(), float64(size)*8/wall.Seconds()/1e6)
				fmt.Printf("ROMECPU-RESULT %s %c %.3f up=%d down=%d\n", shape.name, op, cpu.Seconds()/gb, ch.up, ch.down)
			}
		})
	}
}
