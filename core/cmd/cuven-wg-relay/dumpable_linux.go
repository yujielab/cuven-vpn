package main

import "golang.org/x/sys/unix"

// DESIGN17 A1h: the relay and the root enrollment helper hold relay keys, the server's WireGuard key and, for a
// moment, rotated pre-shared keys. Neither process may be core dumped or ptraced by another process of its user:
// the installer sets LimitCORE=0 on both units, and every mode of this binary marks itself not dumpable before it
// reads a key. A kernel that refuses changes nothing else.
func init() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
