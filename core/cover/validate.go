package cover

import (
	"fmt"
	"time"
)

// Validate checks every bound of a machine. It is the one compiled validator meant for every machine the engines
// accept (module import and machines a client sends the relay in-band, both still to come): a machine that passes
// cannot loop, read outside its tables, or touch the budget, the caps or real packets. What it computes at run time
// is bounded by the interpreter and the engines: MaxEmit dummies and MaxWork draws per event, MaxOffset,
// MinTimer, and the engines' schedule limits.
func (m *Machine) Validate() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", errMachine, m.Name, fmt.Sprintf(format, args...))
	}
	if m.Side != SideClient && m.Side != SideRelay {
		return fail("side %d", m.Side)
	}
	nprof := m.Side.profiles()
	if m.Profiles == 0 || m.Profiles>>nprof != 0 {
		return fail("profiles %#x", m.Profiles)
	}
	if len(m.Name) == 0 || len(m.Name) > maxNameLen {
		return fail("name length %d", len(m.Name))
	}
	for _, c := range []byte(m.Name) {
		if c < '!' || c > '~' {
			return fail("name byte %#x", c)
		}
	}
	if m.States < 1 || m.States > MaxStates {
		return fail("%d states", m.States)
	}
	if len(m.Consts) != nprof {
		return fail("%d constant tables, want %d", len(m.Consts), nprof)
	}
	nconst := len(m.Consts[0])
	if nconst > MaxConsts {
		return fail("%d constants", nconst)
	}
	for _, table := range m.Consts {
		if len(table) != nconst {
			return fail("constant tables differ in length")
		}
		for i, v := range table {
			if v < 0 || v > MaxConstValue {
				return fail("constant %d = %d", i, v)
			}
		}
	}
	if len(m.Dists) > MaxDists {
		return fail("%d class distributions", len(m.Dists))
	}
	for i, d := range m.Dists {
		if d.N < 1 || d.N > MaxDistTotal || len(d.Bins) < 1 || len(d.Bins) > MaxDistBins {
			return fail("class distribution %d shape", i)
		}
		prev := uint16(0)
		for _, bin := range d.Bins {
			if bin.Cum <= prev || bin.Class >= NumClasses {
				return fail("class distribution %d bins", i)
			}
			prev = bin.Cum
		}
		if prev != d.N {
			return fail("class distribution %d does not end at N", i)
		}
	}
	if len(m.GapFillers) > MaxGapFillers {
		return fail("%d gap fillers", len(m.GapFillers))
	}
	for i, g := range m.GapFillers {
		bins := len(g.Burst)
		if bins < 2 || bins > MaxGapBins || len(g.Gap) != bins {
			return fail("gap filler %d bins", i)
		}
		if g.Base < MinWakeGap || g.Base > 100*time.Millisecond ||
			g.Base<<(bins-1) > MaxOffset { // The largest finite deadline is below Base·2^(bins-1).
			return fail("gap filler %d base %v", i, g.Base)
		}
		for _, h := range [][]uint8{g.Burst, g.Gap} {
			finite := 0
			for _, n := range h[:bins-1] {
				finite += int(n)
			}
			if finite == 0 {
				return fail("gap filler %d has an empty histogram", i)
			}
			if h[bins-1] == 0 {
				// Without infinity tokens the filler never goes idle.
				return fail("gap filler %d never goes idle", i)
			}
		}
	}
	if len(m.Tables) > MaxTables {
		return fail("%d tables", len(m.Tables))
	}
	for i, t := range m.Tables {
		if len(t.Edges) < 1 || len(t.Edges) > MaxTableBins || len(t.Weights) != len(t.Edges) {
			return fail("table %d shape", i)
		}
		prev, total := time.Duration(0), 0
		for j, e := range t.Edges {
			if e <= prev || e > MaxOffset {
				return fail("table %d edges", i)
			}
			prev = e
			total += int(t.Weights[j])
		}
		if total == 0 {
			return fail("table %d has no weight", i)
		}
	}
	if len(m.Handlers) > MaxHandlers {
		return fail("%d handlers", len(m.Handlers))
	}
	all := uint32(1)<<m.States - 1
	if m.States == 32 {
		all = ^uint32(0)
	}
	var claimed [evLimit]uint32
	for hi, h := range m.Handlers {
		if h.Event >= evLimit || !m.Side.validEvent(h.Event) {
			return fail("handler %d event %d", hi, h.Event)
		}
		if h.States == 0 || h.States&^all != 0 {
			return fail("handler %d states %#x", hi, h.States)
		}
		if claimed[h.Event]&h.States != 0 {
			return fail("handler %d overlaps another handler", hi)
		}
		claimed[h.Event] |= h.States
		if len(h.Ops) < 1 || len(h.Ops) > MaxOps {
			return fail("handler %d has %d operations", hi, len(h.Ops))
		}
		for oi, op := range h.Ops {
			if err := m.validateOp(h, oi, op, nconst); err != nil {
				return fail("handler %d operation %d: %v", hi, oi, err)
			}
		}
	}
	if n := len(m.appendEncoding(nil)); n > MaxMachineBytes {
		return fail("%d bytes encoded", n)
	}
	return nil
}

func (m *Machine) validateOp(h Handler, at int, op Op, nconst int) error {
	src := func(r Ref) error {
		switch {
		case r.isReg(), r.isImm():
			return nil
		case r.isConst():
			if int(r-refConst) >= nconst {
				return fmt.Errorf("constant %d undefined", r-refConst)
			}
			return nil
		case r.isInput():
			if !validInput(Input(r-refInput), h.Event) {
				return fmt.Errorf("input %d undefined for event %d", r-refInput, h.Event)
			}
			return nil
		}
		return fmt.Errorf("operand %#x", byte(r))
	}
	dst := func(r Ref) error {
		if !r.isReg() {
			return fmt.Errorf("destination %#x is not a register", byte(r))
		}
		return nil
	}
	// static is a constant or an immediate whose value, in every profile, is checked by ok.
	static := func(r Ref, ok func(int64) bool) error {
		switch {
		case r.isImm():
			if !ok(int64(r - refImm)) {
				return fmt.Errorf("immediate %d out of range", r-refImm)
			}
			return nil
		case r.isConst() && int(r-refConst) < nconst:
			for _, table := range m.Consts {
				if !ok(table[r-refConst]) {
					return fmt.Errorf("constant %d out of range", r-refConst)
				}
			}
			return nil
		}
		return fmt.Errorf("operand %#x must be a constant or an immediate", byte(r))
	}
	unused := func(refs ...Ref) error {
		for _, r := range refs {
			if r != 0 {
				return fmt.Errorf("unused operand %#x", byte(r))
			}
		}
		return nil
	}
	all := func(errs ...error) error {
		for _, err := range errs {
			if err != nil {
				return err
			}
		}
		return nil
	}
	dist := func(r Ref) error {
		if r.isInput() {
			// Only the relay's mix selects a distribution at run time; the interpreter checks the value.
			if Input(r-refInput) != InReqMix || h.Event != EvRequest {
				return fmt.Errorf("class distribution from input %d", r-refInput)
			}
			return nil
		}
		return static(r, func(v int64) bool { return v < int64(len(m.Dists)) })
	}
	offsets := func(kind uint8, p1, p2 Ref) error {
		switch kind {
		case DistRayleigh, DistExponential:
			return all(src(p1), unused(p2))
		case DistUniform:
			return all(src(p1), src(p2))
		case DistLogNormal:
			return all(src(p1), static(p2, func(v int64) bool { return v >= 1 && v <= 4000 }))
		case DistEmpirical:
			return all(static(p1, func(v int64) bool { return v < int64(len(m.Tables)) }),
				static(p2, func(v int64) bool { return v >= 1 && v <= 10000 }))
		}
		return fmt.Errorf("distribution %d", kind)
	}
	if op.Code >= opLimit {
		return fmt.Errorf("opcode %d", op.Code)
	}
	if op.Kind != 0 {
		switch op.Code {
		case OpGuard, OpSkipIf, OpRate, OpEngine, OpOffsets, OpOffClass, OpRequest, OpGapReal, OpGapFire:
		default:
			return fmt.Errorf("opcode %d takes no kind", op.Code)
		}
	}
	switch op.Code {
	case OpEnd:
		return unused(op.A, op.B, op.C, op.D)
	case OpMov:
		return all(dst(op.A), src(op.B), unused(op.C, op.D))
	case OpAdd, OpSub, OpMul, OpMin, OpMax, OpDefault, OpUniform:
		return all(dst(op.A), src(op.B), src(op.C), unused(op.D))
	case OpScale:
		permille := func(v int64) bool { return v <= 100000 }
		return all(dst(op.A), src(op.B), static(op.C, permille), static(op.D, permille))
	case OpGuard:
		if op.Kind > CmpNE {
			return fmt.Errorf("comparison %d", op.Kind)
		}
		return all(src(op.A), src(op.B), unused(op.C, op.D))
	case OpSkipIf:
		if op.Kind > CmpAlways {
			return fmt.Errorf("comparison %d", op.Kind)
		}
		if !op.C.isImm() || op.C == Imm(0) || at+int(op.C-refImm) >= len(h.Ops) {
			return fmt.Errorf("skip of %d does not land inside the handler", op.C-refImm)
		}
		return all(src(op.A), src(op.B), unused(op.D))
	case OpChance:
		return all(src(op.A), unused(op.B, op.C, op.D))
	case OpRate:
		if op.Kind >= MaxRateSlots {
			return fmt.Errorf("rate slot %d", op.Kind)
		}
		return all(src(op.A), unused(op.B, op.C, op.D))
	case OpEngine:
		if op.Kind < HookConnectEpisode || op.Kind >= hookLimit || m.Side != SideClient {
			return fmt.Errorf("engine hook %d", op.Kind)
		}
		return unused(op.A, op.B, op.C, op.D)
	case OpOffsets:
		return all(src(op.A), offsets(op.Kind, op.B, op.C), unused(op.D))
	case OpClasses:
		return all(dist(op.A), unused(op.B, op.C, op.D))
	case OpOffClass:
		return all(src(op.A), offsets(op.Kind, op.B, op.C), dist(op.D))
	case OpRequest:
		if m.Side != SideClient || op.Kind > uint8(MixSmall) {
			return fmt.Errorf("request mix %d on side %d", op.Kind, m.Side)
		}
		return all(src(op.A), src(op.B), src(op.C), unused(op.D))
	case OpEmit:
		return all(src(op.A), unused(op.B, op.C, op.D))
	case OpGapReal:
		if int(op.Kind) >= len(m.GapFillers) {
			return fmt.Errorf("gap filler %d", op.Kind)
		}
		return unused(op.A, op.B, op.C, op.D)
	case OpGapFire:
		if int(op.Kind) >= len(m.GapFillers) {
			return fmt.Errorf("gap filler %d", op.Kind)
		}
		return all(static(op.A, func(v int64) bool { return v < NumClasses }), unused(op.B, op.C, op.D))
	case OpTimer:
		return all(src(op.A), unused(op.B, op.C, op.D))
	case OpGoto:
		if !op.A.isImm() || int(op.A-refImm) >= int(m.States) {
			return fmt.Errorf("goto %#x", byte(op.A))
		}
		return unused(op.B, op.C, op.D)
	}
	return fmt.Errorf("opcode %d", op.Code)
}

// Validate checks a set: one side, at most MaxSetMachines machines, each valid, names unique.
func (s *Set) Validate() error {
	if s.Side != SideClient && s.Side != SideRelay {
		return fmt.Errorf("%w: set side %d", errMachine, s.Side)
	}
	if len(s.Machines) > MaxSetMachines {
		return fmt.Errorf("%w: %d machines", errMachine, len(s.Machines))
	}
	seen := map[string]bool{}
	for i := range s.Machines {
		m := &s.Machines[i]
		if m.Side != s.Side {
			return fmt.Errorf("%w: %s runs on the other side", errMachine, m.Name)
		}
		if seen[m.Name] {
			return fmt.Errorf("%w: %s twice", errMachine, m.Name)
		}
		seen[m.Name] = true
		if err := m.Validate(); err != nil {
			return err
		}
	}
	return nil
}
