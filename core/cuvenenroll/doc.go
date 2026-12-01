// Package cuvenenroll is device enrollment with a multi-device code
// (CUVEN1 "t":"enroll"): the key derivations, the sealed registration, the
// wire format between the app and the relay, the protocol between the relay
// and the privileged helper, and the relay's enrollment route.
//
// A code holds a 32-byte code secret. Two keys derive from it: the code relay
// key, with which the relay routes and authorizes enrollment requests, and
// the enroll key, which only the device and the root helper hold. A device
// proves possession of its own X25519 key with a Diffie-Hellman agreement
// with the server's WireGuard key, so the relay can neither authorize an
// enrollment nor read the registration it forwards. Every request value is
// bound to TLS 1.3 exporters of the connection that carries it.
//
// Nothing in this package logs, and no error text contains a key, secret,
// proof, address or other value.
package cuvenenroll
