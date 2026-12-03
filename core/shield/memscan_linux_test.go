//go:build linux

package shield

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// TestNoResidualNames is DESIGN13 §3.11's oracle at the shield's level: 10,000 canary names pass the gates and the
// DNS layers (TLS hellos in one and in three segments, HTTP/1 Hosts, port-53 queries, CNAME answers), blocked and
// passed; then the process's anonymous writable memory is scanned for any canary. The test's own buffers are
// zeroed first, and the needle is kept XOR-masked so the scan cannot find the test itself.
//
// The oracle is the one-P run: the residue is 0. With several Ps a few copies (0 to 4 in 50 runs) sometimes remain
// that no shield buffer holds; they come from runtime state outside the core's code (register saves on signal
// stacks, other threads' stacks) and vanish with one P. Every shield clear is load-bearing: dropping only the device
// queue's leaves 28 to 113 copies, so the default run fails above 16 to catch such a regression.
func TestNoResidualNames(t *testing.T) {
	if testing.Short() {
		t.Skip("memory scan")
	}
	t.Run("one P", func(t *testing.T) {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
		if hits := residualNames(t); hits != 0 {
			t.Fatalf("%d canary copies left in memory", hits)
		}
	})
	t.Run("default", func(t *testing.T) {
		hits := residualNames(t)
		t.Logf("%d canary copies outside the shield's buffers with GOMAXPROCS %d", hits, runtime.GOMAXPROCS(0))
		if hits > 16 {
			t.Fatalf("%d canary copies left in memory", hits)
		}
	})
}

func residualNames(t *testing.T) int {
	const mask = 0x5a
	var tag [10]byte
	rand.Read(tag[:])
	for i := range tag {
		tag[i] = 'a' + tag[i]%26
	}
	masked := make([]byte, len(tag))
	for i := range tag {
		masked[i] = tag[i] ^ mask
	}
	clear(tag[:]) // from here on the tag exists only masked, and in the buffers under test
	// Canary names: "<tag><4 digits>.c.cnry-trk.example" (blocked) and "<tag><4 digits>.c.cnry-ok.example" (passed).
	catalog := &trackerdata.Catalog{Services: []trackerdata.Service{{ID: 1, Name: "canary", Cat: "analytics",
		Category: trackerdata.Analytics, Suffixes: []string{"cnry-trk.example"}, Tier: trackerdata.TierVerified}},
		Cloak: []trackerdata.CloakTarget{{Suffix: "cnry-cloak.example", Service: 1}}}
	brands, err := ParseBrands([]byte("zvorkel zvorkel.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	// The look-alike paths run too: every canary passes through the brand check and the personal shield.
	s := New(Config{Catalog: catalog, Version: 1, DNSInPlace: true, CNAME: true, Brands: brands, Personal: lastTwo})

	name := heapBuffer(64)
	setName := func(i int, zone string) []byte {
		name = name[:0]
		for _, c := range masked {
			name = append(name, c^mask)
		}
		name = strconv.AppendInt(name, int64(1000+i%9000), 10)
		name = append(name, ".c."...)
		name = append(name, zone...)
		return name
	}
	// The test's buffers live on the heap: a stack buffer's contents survive in the old stack when the goroutine's
	// stack grows (Go frees it unzeroed), which would put the test's own copies in the scan.
	hello := heapBuffer(4096)
	packet := heapBuffer(8192)
	query := heapBuffer(512)
	rdataBuf := heapBuffer(256)
	buildHello := func(host []byte, recordSize int) []byte {
		ext := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(ext[2:], uint16(len(host)+5))
		binary.BigEndian.PutUint16(ext[4:], uint16(len(host)+3))
		binary.BigEndian.PutUint16(ext[7:], uint16(len(host)))
		body := hello[:0]
		body = append(body, 1, 0, 0, 0, 3, 3)
		body = append(body, make([]byte, 32)...)
		body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
		exts := len(ext) + len(host) + 4 + 1500 // a padding extension makes the hello span segments
		body = binary.BigEndian.AppendUint16(body, uint16(exts))
		body = append(body, ext...)
		body = append(body, host...)
		body = append(body, 0, 21)
		body = binary.BigEndian.AppendUint16(body, 1500)
		body = append(body, make([]byte, 1500)...)
		size := len(body) - 4
		body[1], body[2], body[3] = byte(size>>16), byte(size>>8), byte(size)
		// The hello in TLS records of recordSize bytes (several records: the gate gathers them in its scratch).
		record := packet[:0]
		for rest := body; len(rest) > 0; {
			n := min(len(rest), recordSize)
			record = append(record, 0x16, 3, 1)
			record = binary.BigEndian.AppendUint16(record, uint16(n))
			record = append(record, rest[:n]...)
			rest = rest[n:]
		}
		clear(body)
		return record
	}
	buildQuery := func(host []byte) []byte {
		q := query[:0]
		q = append(q, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
		for _, label := range bytes.Split(host, []byte(".")) {
			q = append(q, byte(len(label)))
			q = append(q, label...)
		}
		q = append(q, 0, 0, 1, 0, 1)
		return q
	}
	send := func(p []byte, inbound bool) {
		if inbound {
			s.Inbound(p)
		} else {
			s.Outbound(p)
		}
		clear(p)
		if batch := s.DevicePackets(); batch != nil {
			clear(batch)
		}
	}
	for i := range 10_000 {
		zone := "cnry-ok.example"
		if i%2 == 0 {
			zone = "cnry-trk.example"
		}
		host := setName(i, zone)
		port := uint16(20000 + i%40000)
		if only := os.Getenv("SHIELD_MEMSCAN_CASE"); only != "" && only != strconv.Itoa(i%5) {
			continue
		}
		switch i % 5 {
		case 0, 1: // TLS in one segment, then in three out of order
			size := 1 << 14
			if i%4 < 2 {
				size = 300 // multi-record hellos for half of them
			}
			record := buildHello(host, size)
			switch {
			case i%5 == 0 && size == 300 && i%3 == 0:
				// A first segment that ends 1 to 4 bytes into a record header and is never completed: the gate
				// gathers the records before it and must zero them.
				send(tcpPacket(device4, server4, port, 443, 1, 1, tcpACK, record[:2*305+1+i%4]), false)
				send(tcpPacket(device4, server4, port, 443, 1+uint32(2*305+1+i%4), 1, tcpRST, nil), false) // the app gives up
			case i%5 == 0:
				send(tcpPacket(device4, server4, port, 443, 1, 1, tcpACK, record), false)
			default:
				cut := []int{0, 600, 1200, len(record)}
				for _, k := range []int{0, 2, 1} {
					send(tcpPacket(device4, server4, port, 443, 1+uint32(cut[k]), 1, tcpACK, record[cut[k]:cut[k+1]]), false)
				}
			}
			clear(record)
		case 2: // HTTP/1
			head := append(append(append(query[:0], "GET / HTTP/1.1\r\nHost: "...), host...), "\r\n\r\n"...)
			send(tcpPacket(device4, server4, port, 80, 1, 1, tcpACK, head), false)
			clear(head)
		case 3: // port-53 query
			q := buildQuery(host)
			send(udpPacket(device4, []byte{8, 8, 8, 8}, port, 53, q), false)
			clear(q)
		case 4: // an answer aliasing the canary to a cloak zone
			q := buildQuery(host)
			q[2], q[3], q[7] = 0x81, 0x80, 1
			q = append(q, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60)
			target := append(append(packet[:0], host[:len(masked)+4]...), ".cnry-cloak.example"...)
			rdata := rdataBuf[:0]
			for _, label := range bytes.Split(target, []byte(".")) {
				rdata = append(rdata, byte(len(label)))
				rdata = append(rdata, label...)
			}
			rdata = append(rdata, 0)
			q = binary.BigEndian.AppendUint16(q, uint16(len(rdata)))
			q = append(q, rdata...)
			clear(rdata)
			send(udpPacket([]byte{8, 8, 8, 8}, device4, 53, port, q), true)
			clear(q)
			clear(target)
		}
		clear(host)
	}
	clear(hello[:cap(hello)])
	clear(packet[:cap(packet)])
	clear(query[:cap(query)])
	clear(name[:cap(name)])
	if st := s.Stats(); os.Getenv("SHIELD_MEMSCAN_CASE") == "" && (st.Gates["tls"].Blocked < 1000 || st.Gates["dns"].Blocked < 900 || st.Gates["cname"].Blocked < 900 || st.Gates["http"].Blocked < 900) {
		t.Fatalf("the canaries did not take the blocking paths: %+v", st.Gates)
	}
	runtime.GC()
	debug.FreeOSMemory()

	hits := scanMemory(t, masked, mask)
	runtime.KeepAlive(s)
	return hits
}

var heapSink [][]byte

//go:noinline
func heapBuffer(n int) []byte {
	b := make([]byte, 0, n)
	heapSink = append(heapSink, b)
	return b
}

// scanMemory counts occurrences of the masked needle in the process's anonymous writable mappings.
func scanMemory(t *testing.T, masked []byte, mask byte) int {
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		t.Skip("no /proc/self/maps")
	}
	defer maps.Close()
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		t.Skip("no /proc/self/mem")
	}
	defer mem.Close()
	type region struct{ start, end uint64 }
	var regions []region
	scanner := bufio.NewScanner(maps)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || !strings.HasPrefix(fields[1], "rw") || len(fields) >= 6 && !strings.HasPrefix(fields[5], "[heap]") && !strings.HasPrefix(fields[5], "[anon") {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		start, _ := strconv.ParseUint(bounds[0], 16, 64)
		end, _ := strconv.ParseUint(bounds[1], 16, 64)
		regions = append(regions, region{start, end})
	}
	hits := 0
	var debugOut *os.File
	if path := os.Getenv("SHIELD_MEMSCAN_DEBUG"); path != "" {
		debugOut, _ = os.Create(path)
		defer debugOut.Close()
	}
	buf := make([]byte, 1<<20)
	// The scan buffer holds copies of what it read: skip its own memory.
	bufStart := uint64(uintptr(unsafe.Pointer(&buf[0])))
	bufEnd := bufStart + uint64(len(buf))
	for _, r := range regions {
		for off := r.start; off < r.end; off += uint64(len(buf)) {
			n := min(uint64(len(buf)), r.end-off)
			got, err := mem.ReadAt(buf[:n], int64(off))
			if err != nil && got == 0 {
				break
			}
			chunk := buf[:got]
			if off < bufEnd && off+uint64(got) > bufStart {
				lo, hi := max(off, bufStart)-off, min(off+uint64(got), bufEnd)-off
				clear(chunk[lo:hi])
			}
			for i := 0; i+len(masked) <= len(chunk); i++ {
				if chunk[i]^mask != masked[0] {
					continue
				}
				match := true
				for j := 1; j < len(masked); j++ {
					if chunk[i+j]^mask != masked[j] {
						match = false
						break
					}
				}
				if match {
					hits++
					if debugOut != nil {
						lo, hi := max(0, i-128), min(len(chunk), i+96)
						fmt.Fprintf(debugOut, "\n=== hit at %x region %x-%x\n", off+uint64(i), r.start, r.end)
						debugOut.Write(chunk[lo:hi])
					}
				}
			}
		}
	}
	clear(buf)
	return hits
}
