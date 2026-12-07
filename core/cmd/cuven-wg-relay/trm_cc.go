package main

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

// trmBBR3 is the relay's rule for giving a trm session BBRv3 instead of BBRv1: the same as for a bb3 grant
// (bbr3Allowed: the gate, and patch 19 can install it). When agile's experimental opt-in reaches dev, this reads
// bbr3.Allowed() (the gate or -bbr3-experimental) as installDownlink does.
func trmBBR3() bool { return bbr3Allowed(bbr3.GatePassed, bbr3Available) }
