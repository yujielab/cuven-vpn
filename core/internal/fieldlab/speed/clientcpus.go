//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// ClientCPUs, when above 0, gives every process the lab starts in a row's client namespace through Bridge.Command
// (the row's client: a rival's, Rome's product or lab client, Solomon's) the same budget: ClientCPUs CPUs (taskset)
// and GOMAXPROCS=ClientCPUs, a phone-like budget that is equal for every row (the fair cost cell, rome-final). The
// CPUs are the last ClientCPUs of the rows' CPUs (RowCPUs), or of the host's when there is no split. The harness's
// own driver starts through NamespaceArgs and is not pinned to them. The matrix sets it around its cost measure
// only (cuven-matrix -client-cpus); 0 leaves every process as before.
var ClientCPUs int

// clientCPUList is the CPU list the client processes get: the last n of the rows' CPUs.
func clientCPUList(n int) string {
	var cpus []string
	if RowCPUs != "" {
		cpus = strings.Split(RowCPUs, ",")
	} else {
		var all unix.CPUSet
		if unix.SchedGetaffinity(0, &all) == nil {
			for i := range 1024 {
				if all.IsSet(i) {
					cpus = append(cpus, fmt.Sprint(i))
				}
			}
		}
	}
	if len(cpus) > n {
		cpus = cpus[len(cpus)-n:]
	}
	return strings.Join(cpus, ",")
}

// pinClient rewrites a NamespaceArgs command line for a client process under ClientCPUs: its own taskset and
// GOMAXPROCS (set by env on the command line, so a caller that replaces cmd.Env keeps it), in place of the rows'
// taskset. Without ClientCPUs it returns a unchanged.
func pinClient(a []string) []string {
	n := ClientCPUs
	if n <= 0 {
		return a
	}
	if len(a) > 3 && a[0] == "taskset" {
		a = a[3:]
	}
	list := clientCPUList(n)
	if list == "" {
		return append([]string{"env", fmt.Sprintf("GOMAXPROCS=%d", n)}, a...)
	}
	return append([]string{"taskset", "-c", list, "env", fmt.Sprintf("GOMAXPROCS=%d", n)}, a...)
}
