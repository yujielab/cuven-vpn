package cuventransport

import (
	"bufio"
	"bytes"
	"math"
	"os"
	"path"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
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

// hostMemory returns the memory the relay may use: the smaller of its cgroup's limit and physical memory
// (/proc/meminfo MemTotal); 0 when neither is known (not Linux). The cgroup is the process's own, from
// /proc/self/cgroup (v2's "0::path", else v1's memory controller), and its limit is the smallest on the way from it up
// to the hierarchy's root, since every ancestor's limit applies too: under systemd without a private cgroup
// namespace a unit's MemoryMax= is only in its own directory (R2).
func hostMemory(read func(string) ([]byte, error)) uint64 {
	limit := cgroupLimit(read)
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

// cgroupLimit returns the smallest memory limit from the process's cgroup up to the root, or 0 for none.
func cgroupLimit(read func(string) ([]byte, error)) uint64 {
	v2, v1 := "/", ""
	if b, err := read("/proc/self/cgroup"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			if parts[0] == "0" && parts[1] == "" {
				v2 = parts[2]
			} else if slices.Contains(strings.Split(parts[1], ","), "memory") {
				v1 = parts[2]
			}
		}
	}
	if limit, found := walkCgroup(read, "/sys/fs/cgroup", v2, "memory.max"); found {
		return limit
	}
	if v1 == "" {
		v1 = "/"
	}
	limit, _ := walkCgroup(read, "/sys/fs/cgroup/memory", v1, "memory.limit_in_bytes")
	return limit
}

// walkCgroup reads file in root+dir and each of its parents up to root, and returns the smallest limit (0: none) and
// whether any of them could be read.
func walkCgroup(read func(string) ([]byte, error), root, dir, file string) (limit uint64, found bool) {
	dir = path.Clean("/" + dir)
	for {
		if b, err := read(path.Join(root, dir, file)); err == nil {
			found = true
			if v := parseCgroupLimit(b); v > 0 && (limit == 0 || v < limit) {
				limit = v
			}
		}
		if dir == "/" {
			return limit, found
		}
		dir = path.Dir(dir)
	}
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
