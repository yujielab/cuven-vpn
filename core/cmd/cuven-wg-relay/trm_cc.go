package main

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

// trmBBR3 is the relay's rule for giving a trm session BBRv3 instead of BBRv1: the same as for a bb3 grant
// (installDownlink): bbr3.Allowed (the gate, or the operator's -bbr3-experimental) and patch 19 can install it.
func trmBBR3() bool { return bbr3Allowed(bbr3.Allowed(), bbr3Available) }
