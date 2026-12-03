package wg

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

// DESIGN17 E3: agile's in-house BBRv3 is the client's upload controller when the 隧道拥塞控制 picker asks for it
// (实验性). Upload only: the relay grants bb3 for the download only once bbr3.GatePassed.
func init() { newBBR3 = bbr3.NewQUIC }
