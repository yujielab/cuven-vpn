package cover

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

// The Cuven Machine Runtime (CMR, DESIGN15 I5): cover traffic is decided by machines, small bounded programs that
// are data, run by a fixed engine. The engine keeps everything that guards the user: the client-only budget, the
// rate and byte caps, yielding under load, the keepers and the delay line with its 20 ms cap (ROADMAP16 decision
// 11). A machine only decides *when* cover is scheduled and *which size source* each dummy uses.
//
// A machine has up to MaxStates states and one handler per (event, state set). A handler is a straight-line
// program of at most MaxOps operations over sixteen persistent registers, the machine's constants (one table per
// profile, so one machine serves every level), the event's inputs and small immediates. Control flow only skips
// forward, so every handler terminates within MaxOps steps. Randomness comes from the engine's generator, so a run
// is deterministic per seed. Today's FRONT episodes, flow blunting and adaptive gap filling are the built-in
// machines v1 (builtin_v1.go); with one seed they reproduce the schedules of the engine they replaced byte for byte
// (wg and cuventransport golden traces).

// Side is the end a machine runs at.
type Side uint8

const (
	// SideClient machines run in the app's extension and decide upstream cover and downstream requests.
	SideClient Side = 1
	// SideRelay machines run at the relay and execute what the client requested, within the relay's caps.
	SideRelay Side = 2
)

// Profile selects a machine's constant table: the effective level, and for the client whether the path is
// expensive.
type Profile uint8

const (
	ProfileBalanced        Profile = 0
	ProfileStrong          Profile = 1
	ProfileStrongExpensive Profile = 2 // Client only: 强 on an expensive path.
)

// profiles returns how many constant tables a machine of side s carries.
func (s Side) profiles() int {
	switch s {
	case SideClient:
		return 3
	case SideRelay:
		return 2
	}
	return 0
}

// ClientProfile returns the profile of the client parameters at level on the current path, the same choice
// Client makes; it reports false for Off.
func ClientProfile(level Level, expensive, constrained bool) (Profile, bool) {
	switch p := Client(level, expensive, constrained); {
	case p.Level == Off:
		return 0, false
	case p.Level == Balanced:
		return ProfileBalanced, true
	case expensive:
		return ProfileStrongExpensive, true
	default:
		return ProfileStrong, true
	}
}

// RelayProfile returns the relay profile of a granted level; it reports false for Off.
func RelayProfile(granted Level) (Profile, bool) {
	switch granted {
	case Balanced:
		return ProfileBalanced, true
	case Strong:
		return ProfileStrong, true
	}
	return 0, false
}

// EventKind is what woke a machine.
type EventKind uint8

const (
	// EvCarrierUp: a carrier was authorized (client).
	EvCarrierUp EventKind = 1
	// EvIdleEnd: real data (inner transport data with content: never a WireGuard handshake or keepalive), in either
	// direction, after at least IdleEventFloor of silence (client). Input
	// InSilence.
	EvIdleEnd EventKind = 2
	// EvRealSent: a real packet that is not a keepalive left in the machine's direction.
	EvRealSent EventKind = 3
	// EvFlowStart: a new inner flow (client). Inputs InSRTT and InInnerRTT.
	EvFlowStart EventKind = 4
	// EvRequest: a downstream cover request from the client (relay). Inputs InReqCount, InReqWindow, InReqDelay,
	// InReqMix.
	EvRequest EventKind = 5
	// EvTimer: the machine's timer or one of its gap fillers is due.
	EvTimer EventKind = 6
	evLimit EventKind = 7
)

// IdleEventFloor is the shortest silence after which real data raises EvIdleEnd. Shorter silences never wake a
// machine, so the data path stays a swap and a compare.
const IdleEventFloor = time.Second

// validEvent reports whether side s raises event e.
func (s Side) validEvent(e EventKind) bool {
	switch e {
	case EvRealSent, EvTimer:
		return true
	case EvCarrierUp, EvIdleEnd, EvFlowStart:
		return s == SideClient
	case EvRequest:
		return s == SideRelay
	}
	return false
}

// Input names a value the engine hands a machine with an event.
type Input uint8

const (
	InNow       Input = 0 // Nanoseconds since the runtime started, plus one: never 0.
	InRoom      Input = 1 // Events the engine's schedule still accepts.
	InSilence   Input = 2 // EvIdleEnd: the silence that ended.
	InSRTT      Input = 3 // EvFlowStart: the carrier's smoothed RTT, 0 when unknown.
	InInnerRTT  Input = 4 // EvFlowStart: the flow's SYN to SYN-ACK time, 0 when unknown.
	InReqCount  Input = 5 // EvRequest.
	InReqWindow Input = 6 // EvRequest.
	InReqDelay  Input = 7 // EvRequest.
	InReqMix    Input = 8 // EvRequest.
	inLimit     Input = 9
)

// validInput reports whether input in is defined for event e.
func validInput(in Input, e EventKind) bool {
	switch in {
	case InNow, InRoom:
		return true
	case InSilence:
		return e == EvIdleEnd
	case InSRTT, InInnerRTT:
		return e == EvFlowStart
	case InReqCount, InReqWindow, InReqDelay, InReqMix:
		return e == EvRequest
	}
	return false
}

// Ref is an operand: a register, a constant, an input or an immediate.
type Ref uint8

const (
	refReg   = 0x00 // 0x00–0x0f: registers.
	refConst = 0x20 // 0x20–0x3f: constants.
	refInput = 0x40 // 0x40–0x4f: inputs.
	refImm   = 0x80 // 0x80–0xff: immediates 0–127.
)

// Reg names register i (0–15).
func Reg(i int) Ref { return Ref(refReg + i) }

// Const names constant i (0–31) of the current profile's table.
func Const(i int) Ref { return Ref(refConst + i) }

// In names an input.
func In(i Input) Ref { return Ref(refInput + Ref(i)) }

// Imm is the immediate v (0–127).
func Imm(v int) Ref { return Ref(refImm + v) }

func (r Ref) isReg() bool   { return r < refReg+NumRegisters }
func (r Ref) isConst() bool { return r >= refConst && r < refConst+MaxConsts }
func (r Ref) isInput() bool { return r >= refInput && r < refInput+Ref(inLimit) }
func (r Ref) isImm() bool   { return r >= refImm }

// Opcode is one operation.
type Opcode uint8

const (
	OpEnd      Opcode = 0  // Stop the handler.
	OpMov      Opcode = 1  // A = B.
	OpAdd      Opcode = 2  // A = B + C, saturating.
	OpSub      Opcode = 3  // A = B - C, saturating.
	OpMul      Opcode = 4  // A = B × C, saturating.
	OpMin      Opcode = 5  // A = min(B, C).
	OpMax      Opcode = 6  // A = max(B, C).
	OpDefault  Opcode = 7  // A = B when B > 0, else C.
	OpUniform  Opcode = 8  // A = a uniform draw from [B, C] (B when C ≤ B).
	OpScale    Opcode = 9  // A = B × u, u uniform in [C‰, D‰).
	OpGuard    Opcode = 10 // Stop unless A <Kind> B.
	OpSkipIf   Opcode = 11 // Skip the next C operations when A <Kind> B (C an immediate).
	OpChance   Opcode = 12 // Stop with probability 1 - A ppm (no draw when A ≥ 10^6).
	OpRate     Opcode = 13 // Stop when rate slot Kind has passed A events this second; else count one.
	OpEngine   Opcode = 14 // Stop unless the engine grants hook Kind.
	OpOffsets  Opcode = 15 // Draw A offsets from distribution Kind with parameters B, C into the buffer, sorted.
	OpClasses  Opcode = 16 // Draw one size class per buffered offset from class distribution A.
	OpOffClass Opcode = 17 // Draw A (offset from Kind(B, C), class from distribution D) pairs, then sort the offsets.
	OpRequest  Opcode = 18 // Client: attach a downstream request of count A, window B, delay C, mix Kind.
	OpEmit     Opcode = 19 // Schedule the buffer B after now + A and clear it (and the request).
	OpGapReal  Opcode = 20 // Gap filler Kind saw a real packet.
	OpGapFire  Opcode = 21 // When gap filler Kind is due, schedule one dummy of class A now.
	OpTimer    Opcode = 22 // Arm the machine's timer A from now (0 disarms it).
	OpGoto     Opcode = 23 // Enter state A (an immediate).
	opLimit    Opcode = 24
)

// Comparisons for OpGuard and OpSkipIf.
const (
	CmpGE     = 0
	CmpGT     = 1
	CmpLE     = 2
	CmpLT     = 3
	CmpEQ     = 4
	CmpNE     = 5
	CmpAlways = 6 // OpSkipIf only.
)

// Offset distributions for OpOffsets and OpOffClass.
const (
	// DistRayleigh: scale B; draws beyond 4B are dropped (FRONT).
	DistRayleigh = 1
	// DistUniform: uniform on [B, C].
	DistUniform = 2
	// DistLogNormal: median B, shape C‰ (σ = C/1000); draws beyond MaxOffset are dropped.
	DistLogNormal = 3
	// DistExponential: mean B; draws beyond MaxOffset are dropped.
	DistExponential = 4
	// DistEmpirical: table B (a machine Table) scaled by C‰.
	DistEmpirical = 5
	distLimit     = 6
)

// Engine hooks for OpEngine.
const (
	// HookConnectEpisode: the profile's connect episode allowance (State.ConnectEpisode).
	HookConnectEpisode = 1
	hookLimit          = 2
)

// Bounds of a machine. The validator enforces every one of them, and the interpreter clamps every value a program
// computes, so a valid machine can neither loop, allocate without bound nor schedule beyond the engine's limits.
const (
	MaxStates     = 32
	NumRegisters  = 16
	MaxConsts     = 32
	MaxDists      = 8
	MaxDistBins   = 16
	MaxDistTotal  = 1000
	MaxGapFillers = 2
	MaxGapBins    = 16
	MaxTables     = 4
	MaxTableBins  = 256
	MaxHandlers   = 16
	MaxOps        = 64
	MaxRateSlots  = 4
	// MaxEmit is the most dummies all machines together schedule for one event (a request-only dummy included).
	MaxEmit = 2048
	// MaxOffset is the latest a dummy is scheduled after its event (a request-only dummy may come RequestLead later),
	// and the longest timer.
	MaxOffset = 60 * time.Second
	// MaxConstValue bounds every constant (about 18 minutes in nanoseconds).
	MaxConstValue = 1 << 40
	// MaxMachineBytes is the largest encoded machine: it must fit one in-band transfer to the relay (≤ 4 KiB
	// reassembled, core/REGISTRY.md cover flag 0x02).
	MaxMachineBytes = 4096
	// MaxSetMachines is the most machines of one side in a set.
	MaxSetMachines = 8
	// NumClasses is the number of size classes (size sources) a dummy may name.
	NumClasses = 4
	maxNameLen = 32
)

// Op is one operation. Kind is the comparison, distribution, rate slot, hook, mix or gap filler the opcode needs.
type Op struct {
	Code       Opcode
	Kind       uint8
	A, B, C, D Ref
}

// Handler runs Ops when Event arrives while the machine is in one of States (bit i: state i).
type Handler struct {
	Event  EventKind
	States uint32
	Ops    []Op
}

// ClassBin is one bin of a class distribution: draws below Cum (and at or above the previous bin's Cum) pick
// Class.
type ClassBin struct {
	Cum   uint16
	Class Class
}

// ClassDist draws a size class: an integer p uniform in [0, N), then the first bin with p < Cum.
type ClassDist struct {
	N    uint16
	Bins []ClassBin
}

// GapFiller is a WTF-PAD-style adaptive gap filler: two token histograms over log2 bins of Base (bin i covers
// [Base·2^i, Base·2^(i+1)), bin 0 also everything shorter; the last bin is infinity). A real packet moves it to the
// burst histogram, a fired dummy to the gap histogram; drawing infinity makes it idle.
type GapFiller struct {
	Base  time.Duration
	Burst []uint8
	Gap   []uint8
}

// Table is an empirical offset distribution: bin i covers (Edges[i-1], Edges[i]] (from 0 for i = 0) and is drawn
// with weight Weights[i].
type Table struct {
	Edges   []time.Duration
	Weights []uint16
}

// Machine is one cover machine.
type Machine struct {
	Name string
	Side Side
	// Profiles is the set of profiles (bit p) the machine runs in; in any other profile it sleeps and keeps its
	// state.
	Profiles uint8
	States   uint8
	// Consts holds one table per profile of the side (3 for the client, 2 for the relay), all of one length.
	Consts     [][]int64
	Dists      []ClassDist
	GapFillers []GapFiller
	Tables     []Table
	Handlers   []Handler
}

// Set is the machines of one side, run in order for every event.
type Set struct {
	Side     Side
	Machines []Machine
}

var (
	errMachine = errors.New("cover: invalid cover machine")
	magic      = [4]byte{'C', 'M', 'R', '1'}
)

// Encode returns the canonical encoding of m. It fails when m is invalid.
func (m *Machine) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m.appendEncoding(nil), nil
}

func (m *Machine) appendEncoding(b []byte) []byte {
	b = append(b, magic[:]...)
	b = append(b, byte(m.Side), m.Profiles, m.States, byte(len(m.Name)))
	b = append(b, m.Name...)
	nconst := 0
	if len(m.Consts) > 0 {
		nconst = len(m.Consts[0])
	}
	b = append(b, byte(len(m.Consts)), byte(nconst))
	for _, table := range m.Consts {
		for _, v := range table {
			b = binary.BigEndian.AppendUint64(b, uint64(v))
		}
	}
	b = append(b, byte(len(m.Dists)))
	for _, d := range m.Dists {
		b = binary.BigEndian.AppendUint16(b, d.N)
		b = append(b, byte(len(d.Bins)))
		for _, bin := range d.Bins {
			b = binary.BigEndian.AppendUint16(b, bin.Cum)
			b = append(b, byte(bin.Class))
		}
	}
	b = append(b, byte(len(m.GapFillers)))
	for _, g := range m.GapFillers {
		b = binary.BigEndian.AppendUint64(b, uint64(g.Base))
		b = append(b, byte(len(g.Burst)))
		b = append(b, g.Burst...)
		b = append(b, g.Gap...)
	}
	b = append(b, byte(len(m.Tables)))
	for _, t := range m.Tables {
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.Edges)))
		for i := range t.Edges {
			b = binary.BigEndian.AppendUint64(b, uint64(t.Edges[i]))
			b = binary.BigEndian.AppendUint16(b, t.Weights[i])
		}
	}
	b = append(b, byte(len(m.Handlers)))
	for _, h := range m.Handlers {
		b = append(b, byte(h.Event))
		b = binary.BigEndian.AppendUint32(b, h.States)
		b = append(b, byte(len(h.Ops)))
		for _, op := range h.Ops {
			b = append(b, byte(op.Code), op.Kind, byte(op.A), byte(op.B), byte(op.C), byte(op.D))
		}
	}
	return b
}

// decoder reads an encoding and fails closed on any truncation.
type decoder struct {
	b   []byte
	bad bool
}

func (d *decoder) u8() uint8 {
	if len(d.b) < 1 {
		d.bad = true
		return 0
	}
	v := d.b[0]
	d.b = d.b[1:]
	return v
}

func (d *decoder) u16() uint16 {
	if len(d.b) < 2 {
		d.bad = true
		return 0
	}
	v := binary.BigEndian.Uint16(d.b)
	d.b = d.b[2:]
	return v
}

func (d *decoder) u32() uint32 {
	if len(d.b) < 4 {
		d.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(d.b)
	d.b = d.b[4:]
	return v
}

func (d *decoder) u64() uint64 {
	if len(d.b) < 8 {
		d.bad = true
		return 0
	}
	v := binary.BigEndian.Uint64(d.b)
	d.b = d.b[8:]
	return v
}

func (d *decoder) bytes(n int) []byte {
	if len(d.b) < n {
		d.bad = true
		return nil
	}
	v := d.b[:n:n]
	d.b = d.b[n:]
	return v
}

// ParseMachine decodes and validates one machine. b must hold exactly one encoding of at most MaxMachineBytes.
func ParseMachine(b []byte) (Machine, error) {
	if len(b) > MaxMachineBytes {
		return Machine{}, errMachine
	}
	d := &decoder{b: b}
	m, err := d.machine()
	if err != nil || d.bad || len(d.b) != 0 {
		return Machine{}, errMachine
	}
	if err := m.Validate(); err != nil {
		return Machine{}, err
	}
	return m, nil
}

func (d *decoder) machine() (Machine, error) {
	var m Machine
	if head := d.bytes(4); len(head) != 4 || [4]byte(head) != magic {
		return m, errMachine
	}
	m.Side, m.Profiles, m.States = Side(d.u8()), d.u8(), d.u8()
	name := d.bytes(int(d.u8()))
	m.Name = string(name)
	ntables, nconst := int(d.u8()), int(d.u8())
	if d.bad || ntables > 3 || nconst > MaxConsts {
		return m, errMachine
	}
	m.Consts = make([][]int64, ntables)
	for i := range m.Consts {
		m.Consts[i] = make([]int64, nconst)
		for j := range m.Consts[i] {
			m.Consts[i][j] = int64(d.u64())
		}
	}
	ndists := int(d.u8())
	if ndists > MaxDists {
		return m, errMachine
	}
	m.Dists = make([]ClassDist, ndists)
	for i := range m.Dists {
		m.Dists[i].N = d.u16()
		nbins := int(d.u8())
		if nbins > MaxDistBins {
			return m, errMachine
		}
		m.Dists[i].Bins = make([]ClassBin, nbins)
		for j := range m.Dists[i].Bins {
			m.Dists[i].Bins[j] = ClassBin{Cum: d.u16(), Class: Class(d.u8())}
		}
	}
	ngf := int(d.u8())
	if ngf > MaxGapFillers {
		return m, errMachine
	}
	m.GapFillers = make([]GapFiller, ngf)
	for i := range m.GapFillers {
		m.GapFillers[i].Base = time.Duration(d.u64())
		nbins := int(d.u8())
		if nbins > MaxGapBins {
			return m, errMachine
		}
		m.GapFillers[i].Burst = append([]uint8(nil), d.bytes(nbins)...)
		m.GapFillers[i].Gap = append([]uint8(nil), d.bytes(nbins)...)
	}
	ntab := int(d.u8())
	if ntab > MaxTables {
		return m, errMachine
	}
	m.Tables = make([]Table, ntab)
	for i := range m.Tables {
		nbins := int(d.u16())
		if nbins > MaxTableBins {
			return m, errMachine
		}
		m.Tables[i].Edges = make([]time.Duration, nbins)
		m.Tables[i].Weights = make([]uint16, nbins)
		for j := range nbins {
			m.Tables[i].Edges[j] = time.Duration(d.u64())
			m.Tables[i].Weights[j] = d.u16()
		}
	}
	nh := int(d.u8())
	if nh > MaxHandlers {
		return m, errMachine
	}
	m.Handlers = make([]Handler, nh)
	for i := range m.Handlers {
		h := &m.Handlers[i]
		h.Event, h.States = EventKind(d.u8()), d.u32()
		nops := int(d.u8())
		if nops > MaxOps {
			return m, errMachine
		}
		h.Ops = make([]Op, nops)
		for j := range h.Ops {
			op := d.bytes(6)
			if op == nil {
				return m, errMachine
			}
			h.Ops[j] = Op{Code: Opcode(op[0]), Kind: op[1], A: Ref(op[2]), B: Ref(op[3]), C: Ref(op[4]), D: Ref(op[5])}
		}
	}
	return m, nil
}

// Encode returns the canonical encoding of the set: a count and each machine with a two-byte length.
func (s *Set) Encode() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b := []byte{byte(s.Side), byte(len(s.Machines))}
	for i := range s.Machines {
		enc := s.Machines[i].appendEncoding(nil)
		b = binary.BigEndian.AppendUint16(b, uint16(len(enc)))
		b = append(b, enc...)
	}
	return b, nil
}

// ParseSet decodes and validates a set.
func ParseSet(b []byte) (Set, error) {
	d := &decoder{b: b}
	s := Set{Side: Side(d.u8())}
	n := int(d.u8())
	if d.bad || n > MaxSetMachines {
		return Set{}, errMachine
	}
	for range n {
		enc := d.bytes(int(d.u16()))
		if d.bad {
			return Set{}, errMachine
		}
		m, err := ParseMachine(enc)
		if err != nil {
			return Set{}, err
		}
		s.Machines = append(s.Machines, m)
	}
	if len(d.b) != 0 {
		return Set{}, errMachine
	}
	if err := s.Validate(); err != nil {
		return Set{}, err
	}
	return s, nil
}

// Digest is the set's 8-byte identity: the first bytes of the SHA-256 of its encoding. It is what a client
// is to announce as `cm=<16 hex>` (WP-NEG) when it runs anything but the built-in machines, which announce zeros.
func (s *Set) Digest() ([8]byte, error) {
	enc, err := s.Encode()
	if err != nil {
		return [8]byte{}, err
	}
	sum := sha256.Sum256(enc)
	return [8]byte(sum[:8]), nil
}
