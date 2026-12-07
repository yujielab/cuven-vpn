//go:build fieldlab && advlab && lossrepair

package fieldlab

import "github.com/yujielab/cuven-vpn/core/wg"

// enableLossRepair turns the client's loss repair (shield's LOSSY-1
// experiment) on or off.
func enableLossRepair(on bool) error {
	wg.EnableLossRepair(on)
	return nil
}
