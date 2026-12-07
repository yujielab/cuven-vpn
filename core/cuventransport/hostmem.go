package cuventransport

import (
	"bufio"
	"bytes"
	"math"
	"os"
	"runtime/debug"
	"strconv"
)

// carrierWindowBudget returns the window budget of the relay's carrier connections (https3Slot.growWindow): a quarter
// of GOMEMLIMIT when one is set; otherwise an eighth of the host's memory (its cgroup limit, else physical memory), so
// that a small VPS does not promise windows above its RAM; at most carrierWindowBudgetMax either way (R2's minor).
func carrierWindowBudget() uint64 {
	return windowBudgetFor(debug.SetMemoryLimit(-1), hostMemory(os.ReadFile))
}

// windowBudgetFor is carrierWindowBudget for a GOMEMLIMIT (math.MaxInt64: unset) and a host memory (0: unknown).
func windowBudgetFor(goMemLimit int64, host uint64) uint64 {
	budget := uint64(carrierWindowBudgetMax)
	if goMemLimit > 0 && goMemLimit != math.MaxInt64 {
		return min(budget, uint64(goMemLimit)/4)
	}
	if host > 0 {
		budget = min(budget, host/8)
	}
	return budget
}

// hostMemory returns the memory the relay may use: the smaller of its cgroup's limit (v2 memory.max, else v1
// memory.limit_in_bytes; "max" or a value of 2^62 or more is no limit) and physical memory (/proc/meminfo MemTotal);
// 0 when neither is known (not Linux).
func hostMemory(read func(string) ([]byte, error)) uint64 {
	var limit uint64
	if b, err := read("/sys/fs/cgroup/memory.max"); err == nil {
		limit = parseCgroupLimit(b)
	} else if b, err := read("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		limit = parseCgroupLimit(b)
	}
	var physical uint64
	if b, err := read("/proc/meminfo"); err == nil {
		physical = parseMemTotal(b)
	}
	switch {
	case limit == 0:
		return physical
	case physical == 0:
		return limit
	}
	return min(limit, physical)
}

// parseCgroupLimit reads a cgroup memory limit in bytes; 0 for "max", an unlimited v1 value or anything unreadable.
func parseCgroupLimit(b []byte) uint64 {
	v, err := strconv.ParseUint(string(bytes.TrimSpace(b)), 10, 64)
	if err != nil || v >= 1<<62 {
		return 0
	}
	return v
}

// parseMemTotal reads MemTotal from /proc/meminfo, in bytes; 0 if absent.
func parseMemTotal(b []byte) uint64 {
	scanner := bufio.NewScanner(bytes.NewReader(b))
	for scanner.Scan() {
		fields := bytes.Fields(scanner.Bytes())
		if len(fields) >= 2 && string(fields[0]) == "MemTotal:" {
			kb, err := strconv.ParseUint(string(fields[1]), 10, 64)
			if err != nil || kb > math.MaxUint64/1024 {
				return 0
			}
			return kb * 1024
		}
	}
	return 0
}
