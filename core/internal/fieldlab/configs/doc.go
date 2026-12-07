// Package configs renders the server and client configuration of every competitor in DESIGN18 §1, each as its own
// documentation recommends for a censored network, for the W7 field lab (core/internal/fieldlab).
//
// Everything is loopback or lab-network only: the server listens on the lab's server address (a veth in a network
// namespace), certificates come from a test CA generated per render, keys are generated per render, and nothing names
// a host outside the lab. Every protocol's renderer quotes the documentation it follows, with its URL and the version
// it was read at.
//
// The lab runs the competitors as separate processes; nothing here links them, and the package is built only with the
// fieldlab tag (never into the app or the relay). See DESIGN18 §1 and §2.3, and DESIGN19 §2.5.
package configs
