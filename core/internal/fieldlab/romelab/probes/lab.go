//go:build fieldlab && advlab && linux

package probes

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/fet"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// SinkPort is the sink's TCP port in the server namespace; SitePort the lab site's (Hysteria 2's masquerade upstream).
const (
	SinkPort = 19000
	SitePort = 8443
)

func self() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

// Prober runs one prober job in the client namespace and decodes its JSON.
func Prober(b *speed.Bridge, s Spec, out any) error {
	spec, _ := json.Marshal(s)
	cmd := b.Command(b.ClientNS, self())
	cmd.Env = append(speed.CleanEnv(), RoleEnv+"=prober", SpecEnv+"="+string(spec))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("prober %s: %v: %s", s.Kind, err, strings.TrimSpace(stderr.String()))
	}
	return json.Unmarshal(data, out)
}

// daemon is a process in a namespace.
type daemon struct {
	cmd *exec.Cmd
	log *os.File
}

func (d *daemon) stop() {
	if d == nil || d.cmd.Process == nil {
		return
	}
	_ = d.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = d.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = d.cmd.Process.Kill()
		<-done
	}
	if d.log != nil {
		d.log.Close()
	}
}

func startDaemon(b *speed.Bridge, ns, dir, label string, env []string, binary string, args ...string) (*daemon, error) {
	log, err := os.Create(filepath.Join(dir, label+".log"))
	if err != nil {
		return nil, err
	}
	cmd := b.Command(ns, binary, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, env...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	return &daemon{cmd: cmd, log: log}, nil
}

// StartSink starts the sink in the server namespace; Accepts returns the lines it has written.
func StartSink(b *speed.Bridge, dir string) (stop func(), accepts func() []string, err error) {
	file := filepath.Join(dir, "sink.txt")
	cmd := b.Command(b.ServerNS, self())
	cmd.Env = append(speed.CleanEnv(), RoleEnv+"=sink", fmt.Sprintf("%s=:%d|%s", SpecEnv, SinkPort, file))
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("sink did not start")
	}
	return func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }, func() []string {
		data, _ := os.ReadFile(file)
		return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(data)), " ", "_"))
	}, nil
}

// Hysteria is a Hysteria 2 server (and, with Client, client) in the lab: tlab's configuration
// (configs.Hysteria2BBR), optionally without the masquerade section or with Salamander obfuscation.
type Hysteria struct {
	Bin, Dir string
	// Variant: "masquerade" (tlab's file unchanged), "masquerade-tcp" (plus masquerade.listenHTTPS on TCP 443), "none" (no masquerade section: the server's default),
	// "salamander" (obfs added on both sides, as Hysteria 2's documentation writes it).
	Variant string
	Client  bool
	// Site starts the lab site on SitePort, the masquerade's upstream.
	Site bool

	Password string
	procs    []*daemon
}

func (h *Hysteria) Stop() {
	for i := len(h.procs) - 1; i >= 0; i-- {
		h.procs[i].stop()
	}
}

// Start renders tlab's files for the bridge, edits them for the variant and starts the processes.
func (h *Hysteria) Start(b *speed.Bridge) error {
	lab := configs.DefaultLab(h.Dir)
	lab.ServerIP, lab.ClientIP = speed.ServerAddr.String(), speed.ClientAddr.String()
	setup, err := configs.Render(configs.Hysteria2BBR, lab)
	if err != nil {
		return err
	}
	serverFile, clientFile := filepath.Join(h.Dir, "hy-server.yaml"), filepath.Join(h.Dir, "hy-client.yaml")
	server, err := os.ReadFile(serverFile)
	if err != nil {
		return err
	}
	client, err := os.ReadFile(clientFile)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(client), "\n") {
		if v, ok := strings.CutPrefix(line, "auth: "); ok {
			h.Password = strings.TrimSpace(v)
		}
	}
	switch h.Variant {
	case "none":
		i := bytes.Index(server, []byte("masquerade:"))
		if i < 0 {
			return fmt.Errorf("no masquerade section in tlab's server file")
		}
		server = server[:i]
	case "masquerade-tcp":
		// Hysteria 2's full server configuration: the masquerade also served over HTTPS on TCP.
		server = append(server, fmt.Sprintf("  listenHTTPS: %s:443\n", speed.ServerAddr)...)
	case "salamander":
		obfs := "obfs:\n  type: salamander\n  salamander:\n    password: fieldlab-salamander-password\n"
		server, client = append(server, obfs...), append(client, obfs...)
	}
	if err := os.WriteFile(serverFile, server, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(clientFile, client, 0o600); err != nil {
		return err
	}
	if h.Site {
		d, err := startDaemon(b, b.ServerNS, h.Dir, "site", nil, filepath.Join(h.Bin, "fieldlab-site"),
			"-https", fmt.Sprintf("%s:%d", speed.ServerAddr, SitePort), "-cert", filepath.Join(h.Dir, "cert.pem"), "-key", filepath.Join(h.Dir, "key.pem"))
		if err != nil {
			return err
		}
		h.procs = append(h.procs, d)
		if !romelab.Listening(b, b.ServerNS, "tcp", SitePort) {
			return fmt.Errorf("site not ready")
		}
	}
	d, err := startDaemon(b, b.ServerNS, h.Dir, "server", setup.Server.Daemon.Env, filepath.Join(h.Bin, "hysteria"), setup.Server.Daemon.Args...)
	if err != nil {
		return err
	}
	h.procs = append(h.procs, d)
	if !romelab.Listening(b, b.ServerNS, "udp", 443) {
		out, _ := os.ReadFile(filepath.Join(h.Dir, "server.log"))
		return fmt.Errorf("hysteria server not ready: %s", out)
	}
	if h.Client {
		d, err := startDaemon(b, b.ClientNS, h.Dir, "client", setup.Client.Daemon.Env, filepath.Join(h.Bin, "hysteria"), setup.Client.Daemon.Args...)
		if err != nil {
			return err
		}
		h.procs = append(h.procs, d)
		if !romelab.Listening(b, b.ClientNS, "tcp", 1080) {
			out, _ := os.ReadFile(filepath.Join(h.Dir, "client.log"))
			return fmt.Errorf("hysteria client not ready: %s", out)
		}
	}
	return nil
}

// Packet is one captured IPv4 packet's transport part.
type Packet struct {
	At      time.Time
	Up      bool
	UDP     bool
	Src     [4]byte
	Dst     [4]byte
	SPort   uint16
	DPort   uint16
	Seq     uint32
	Payload []byte
}

// Capture records the first Max packets with a transport payload that cross the bridge.
type Capture struct {
	mu      sync.Mutex
	Max     int
	Packets []Packet
}

// Filter is the bridge filter: it drops nothing.
func (c *Capture) Filter(pkt []byte, up bool, now time.Time) (bool, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if len(pkt) < ihl+8 {
		return false, false
	}
	l4 := pkt[ihl:]
	p := Packet{At: now, Up: up, Src: [4]byte(pkt[12:16]), Dst: [4]byte(pkt[16:20]), SPort: binary.BigEndian.Uint16(l4), DPort: binary.BigEndian.Uint16(l4[2:])}
	switch pkt[9] {
	case 17:
		p.UDP = true
		p.Payload = append([]byte(nil), l4[8:]...)
	case 6:
		if len(l4) < 20 {
			return false, false
		}
		off := int(l4[12]>>4) * 4
		if len(l4) < off {
			return false, false
		}
		p.Seq = binary.BigEndian.Uint32(l4[4:8])
		p.Payload = append([]byte(nil), l4[off:]...)
	default:
		return false, false
	}
	if len(p.Payload) == 0 {
		return false, false
	}
	c.mu.Lock()
	if len(c.Packets) < c.Max {
		c.Packets = append(c.Packets, p)
	}
	c.mu.Unlock()
	return false, false
}

// Snapshot returns the packets so far.
func (c *Capture) Snapshot() []Packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Packet(nil), c.Packets...)
}

// Flight is what a passive observer reads from a client's first packets.
type Flight struct {
	Transport string `json:"transport"`
	// FirstPayload is the size of the first client packet's transport payload.
	FirstPayload int     `json:"first_payload_bytes"`
	FirstByte    string  `json:"first_byte"`
	BitsPerByte  float64 `json:"bits_set_per_byte"`
	// QUICInitial: the first datagram opens as a QUIC Initial with the keys anyone derives from its connection ID.
	QUICInitial bool `json:"quic_initial_readable"`
	// HelloReadable: a complete TLS ClientHello was read from the flight; HelloDatagrams is how many packets it spans.
	HelloReadable bool   `json:"client_hello_readable"`
	HelloPackets  int    `json:"client_hello_packets"`
	SNI           string `json:"server_name"`
	// NameInFirstPacket: the server name is in the first datagram's CRYPTO data contiguous from offset 0, its frames
	// placed by offset: what a reader of that one packet has before the first gap (QUIC only).
	NameInFirstPacket bool     `json:"server_name_in_first_packet_in_order"`
	ALPN              []string `json:"alpn"`
	Groups            []string `json:"supported_groups"`
	KeyShares         []string `json:"key_shares"`
	ECH               bool     `json:"ech_extension"`
	ServerGroup       string   `json:"server_selected_group"`
	FETFlagged        bool     `json:"fet_flagged"`
	FETIfUDP          bool     `json:"fet_flagged_if_rule_covered_udp"`
	FETExemptions     []string `json:"fet_exemptions"`
	Note              string   `json:"note,omitempty"`
}

func groupName(g uint16) string {
	switch {
	case g&0x0f0f == 0x0a0a:
		return "GREASE"
	case g == 0x11ec:
		return "X25519MLKEM768"
	case g == 0x001d:
		return "X25519"
	case g == 0x0017:
		return "P-256"
	case g == 0x0018:
		return "P-384"
	case g == 0x0019:
		return "P-521"
	}
	return fmt.Sprintf("0x%04x", g)
}

func bitsPerByte(p []byte) float64 {
	n := 0
	for _, b := range p {
		for ; b != 0; b &= b - 1 {
			n++
		}
	}
	return float64(n) / float64(max(len(p), 1))
}

func (f *Flight) judge(t fet.Transport, first []byte) {
	f.FirstPayload, f.FirstByte, f.BitsPerByte = len(first), fmt.Sprintf("0x%02x", first[0]), bitsPerByte(first)
	v := fet.Judge(t, first)
	f.FETFlagged, f.FETIfUDP = v.Flagged, v.Hypothetical
	f.FETExemptions = []string{}
	for _, e := range []fet.Exemption{fet.NotTCP, fet.Empty, fet.Ex1, fet.Ex2, fet.Ex3, fet.Ex4, fet.Ex5TLS, fet.Ex5HTTP} {
		if v.Holds&e != 0 {
			f.FETExemptions = append(f.FETExemptions, e.String())
		}
	}
}

func (f *Flight) hello(handshake []byte) {
	h, ok := tlshello.ParseClientHello(handshake)
	if !ok {
		return
	}
	f.HelloReadable = true
	_, f.SNI = tlshello.ParseHandshake(handshake)
	f.ALPN, f.Groups, f.KeyShares = []string{}, []string{}, []string{}
	if d, ok := h.Extension(10); ok && len(d) >= 2 {
		for g := range tlshello.U16s(d[2:]) {
			f.Groups = append(f.Groups, groupName(g))
		}
	}
	if d, ok := h.Extension(51); ok && len(d) >= 2 {
		for d = d[2:]; len(d) >= 4; {
			g, n := binary.BigEndian.Uint16(d), int(binary.BigEndian.Uint16(d[2:]))
			f.KeyShares = append(f.KeyShares, fmt.Sprintf("%s (%d bytes)", groupName(g), n))
			if len(d) < 4+n {
				break
			}
			d = d[4+n:]
		}
	}
	if d, ok := h.Extension(16); ok && len(d) >= 2 {
		for d = d[2:]; len(d) >= 1 && len(d) >= 1+int(d[0]); d = d[1+int(d[0]):] {
			f.ALPN = append(f.ALPN, string(d[1:1+int(d[0])]))
		}
	}
	_, f.ECH = h.Extension(0xfe0d)
}

// serverHelloGroup reads the selected group from a ServerHello handshake message's first bytes.
func serverHelloGroup(m []byte) string {
	if len(m) < 4+2+32+1 || m[0] != 2 {
		return ""
	}
	p := m[4+2+32:]
	sid := int(p[0])
	if len(p) < 1+sid+3+2 {
		return ""
	}
	p = p[1+sid+3:]
	p = p[2:]
	for len(p) >= 4 {
		typ, n := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if typ == 51 && len(p) >= 6 {
			return groupName(binary.BigEndian.Uint16(p[4:]))
		}
		if len(p) < 4+n {
			return ""
		}
		p = p[4+n:]
	}
	return ""
}

func varint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

// serverInitialCrypto opens a server Initial packet (keys from the client's first Destination Connection ID, RFC 9001
// §5.2) and returns the CRYPTO data at offset 0.
func serverInitialCrypto(datagram []byte, version uint32, dcid []byte) []byte {
	h, ok := quicinitial.ParseLongHeader(datagram)
	if !ok || h.Type != quicinitial.TypeInitial || h.End > len(datagram) || h.PNOffset+20 > h.End {
		return nil
	}
	keys, ok := quicinitial.InitialKeys(version, dcid, true)
	if !ok {
		return nil
	}
	pkt := append([]byte(nil), datagram[:h.End]...)
	hp, _ := aes.NewCipher(keys.HP[:])
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[h.PNOffset+4:h.PNOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&3) + 1
	nonce := keys.IV
	for i := range pnLen {
		pkt[h.PNOffset+i] ^= mask[1+i]
		nonce[12-pnLen+i] ^= pkt[h.PNOffset+i]
	}
	block, _ := aes.NewCipher(keys.Key[:])
	aead, _ := cipher.NewGCM(block)
	plain, err := aead.Open(nil, nonce[:], pkt[h.PNOffset+pnLen:], pkt[:h.PNOffset+pnLen])
	if err != nil {
		return nil
	}
	for len(plain) > 0 {
		switch plain[0] {
		case 0x00, 0x01:
			plain = plain[1:]
		case 0x02, 0x03:
			ecn := plain[0] == 0x03
			p := plain[1:]
			var v [4]uint64
			for i := range v {
				x, n := varint(p)
				if n == 0 {
					return nil
				}
				v[i], p = x, p[n:]
			}
			extra := int(v[2]) * 2
			if ecn {
				extra += 3
			}
			for range extra {
				_, n := varint(p)
				if n == 0 {
					return nil
				}
				p = p[n:]
			}
			plain = p
		case 0x06:
			p := plain[1:]
			off, n := varint(p)
			if n == 0 {
				return nil
			}
			p = p[n:]
			size, n := varint(p)
			if n == 0 || len(p) < n+int(size) {
				return nil
			}
			if off == 0 {
				return p[n : n+int(size)]
			}
			plain = p[n+int(size):]
		default:
			return nil
		}
	}
	return nil
}

// records strips TLS record headers from a stream prefix and returns the handshake bytes.
func records(stream []byte) []byte {
	var out []byte
	for len(stream) >= 5 && stream[0] == 0x16 {
		n := int(binary.BigEndian.Uint16(stream[3:5]))
		if len(stream) < 5+n {
			out = append(out, stream[5:]...)
			break
		}
		out = append(out, stream[5:5+n]...)
		stream = stream[5+n:]
	}
	return out
}

// Analyze reads a capture as a passive observer would: the client's first flight to port 443.
func Analyze(packets []Packet) Flight {
	var f Flight
	var ups, downs []Packet
	for _, p := range packets {
		if p.Up && p.DPort == 443 {
			ups = append(ups, p)
		} else if !p.Up && p.SPort == 443 {
			downs = append(downs, p)
		}
	}
	if len(ups) == 0 {
		f.Note = "no client packet to port 443 captured"
		return f
	}
	first := ups[0]
	if !first.UDP {
		f.Transport = "TCP"
		f.judge(fet.TCP, first.Payload)
		var stream []byte
		next := first.Seq
		for _, p := range ups {
			if !p.UDP && p.SPort == first.SPort && p.Seq == next {
				stream = append(stream, p.Payload...)
				next += uint32(len(p.Payload))
				f.HelloPackets++
				if r, _ := tlshello.Parse(stream); r != tlshello.More {
					break
				}
			}
		}
		f.hello(records(stream))
		for _, p := range downs {
			if !p.UDP && p.DPort == first.SPort {
				f.ServerGroup = serverHelloGroup(records(p.Payload))
				break
			}
		}
		return f
	}
	f.Transport = "UDP"
	f.judge(fet.UDP, first.Payload)
	opener, asm := quicinitial.NewOpener(), &quicinitial.Assembly{}
	version, dcid, ok := quicinitial.DCID(first.Payload)
	for _, p := range ups {
		if !p.UDP || p.SPort != first.SPort {
			continue
		}
		r := opener.Open(p.Payload, asm)
		if r == quicinitial.NotInitial || r == quicinitial.Invalid {
			break
		}
		f.QUICInitial = true
		f.HelloPackets++
		if r == quicinitial.Done {
			f.hello(asm.Hello())
			break
		}
	}
	if !f.QUICInitial {
		f.HelloPackets = 0
		f.Note = "the first datagram does not open as a QUIC version 1 or 2 Initial"
		return f
	}
	if f.SNI != "" {
		one, oneAsm := quicinitial.NewOpener(), &quicinitial.Assembly{}
		oneAsm.Reset()
		if r := one.Open(first.Payload, oneAsm); r == quicinitial.More || r == quicinitial.Done {
			f.NameInFirstPacket = bytes.Contains(oneAsm.Prefix(), []byte(f.SNI))
		}
	}
	if ok {
		for _, p := range downs {
			if p.UDP && p.DPort == first.SPort {
				if c := serverInitialCrypto(p.Payload, version, append([]byte(nil), dcid...)); c != nil {
					f.ServerGroup = serverHelloGroup(c)
					break
				}
			}
		}
	}
	return f
}
