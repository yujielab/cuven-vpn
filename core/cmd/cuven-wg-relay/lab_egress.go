//go:build !fieldlab

package main

import "net/netip"

// labEgressAllow is the field lab's TCP-TERM egress exemption; release builds have none.
func labEgressAllow() []netip.Prefix { return nil }
