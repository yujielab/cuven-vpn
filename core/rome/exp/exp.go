// Package exp holds Cuven Rome's experiment switches (R18 research prototypes). Every switch is off unless it is
// named: nothing here changes a default. The relay names them with -rome-exp, the app's core with
// mobile.SetRomeExperiments, both as a comma-separated list; a name may carry a value (name=value). Unknown names
// are kept and ignored, so an old build takes a newer list.
//
// The set is process-wide and read at the points where a session, a connection or a flow is set up: change it
// before the session starts.
package exp

import (
	"strings"
	"sync/atomic"
)

var current atomic.Pointer[map[string]string]

// Set replaces the experiment set with the comma-separated list csv ("" clears it).
func Set(csv string) {
	m := make(map[string]string)
	for _, item := range strings.Split(csv, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, value, _ := strings.Cut(item, "=")
		m[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	current.Store(&m)
}

// On reports whether the experiment name is in the set.
func On(name string) bool {
	_, ok := Value(name)
	return ok
}

// Value returns the experiment's value ("" when it was named without one) and whether it is in the set.
func Value(name string) (string, bool) {
	m := current.Load()
	if m == nil {
		return "", false
	}
	v, ok := (*m)[name]
	return v, ok
}

// String is the set as Set takes it, in no particular order.
func String() string {
	m := current.Load()
	if m == nil {
		return ""
	}
	var parts []string
	for k, v := range *m {
		if v != "" {
			k += "=" + v
		}
		parts = append(parts, k)
	}
	return strings.Join(parts, ",")
}
