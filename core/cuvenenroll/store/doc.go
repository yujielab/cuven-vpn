// Package store keeps the server state of device enrollment: the
// multi-device codes, the clients and devices, the relay and enrollment key
// files, the revocation tombstones and the WireGuard configuration of the
// interface wg-cuven. It changes several files at once with a journaled
// transaction that a crash cannot leave half done, allocates tunnel
// addresses and names, registers devices for the root helper and runs the
// admin operations of cuvenctl.
//
// The caller holds the lock (/etc/cuven/lock) around every operation. No
// error text or log line contains a key, secret, proof or address.
package store
