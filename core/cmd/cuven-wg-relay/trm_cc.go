package main

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

// trmBBR3 is the relay's rule for giving a trm session BBRv3 instead of BBRv1: the same as for a bb3 grant
// (installDownlink): bbr3.Allowed (the gate, or the operator's -bbr3-experimental) and patch 19 can install it.
// Only with -trm-cc bbr3: the default bbr1 keeps trm on BBRv1 (shield's lossy A/B, lead 2026-12-07).
func trmBBR3() bool { return trmCC == "bbr3" && bbr3Allowed(bbr3.Allowed(), bbr3Available) }

// trmCC is -trm-cc (flags_cc.go).
var trmCC = "bbr1"
