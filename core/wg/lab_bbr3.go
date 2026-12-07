//go:build fieldlab && advlab

package wg

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

// LabInstallBBR3 makes 「BBRv3（实验性）」 upload with agile's BBRv3 before bbr3.GatePassed, for fieldlab's cc=bbr3
// rows only (the fieldlab and advlab tags; no shipped build has it), as the E6 lab does in cc_lab_test.go.
func LabInstallBBR3() { newBBR3 = bbr3.NewQUIC }
