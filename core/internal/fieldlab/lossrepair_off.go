//go:build fieldlab && advlab && !lossrepair

package fieldlab

import "errors"

// enableLossRepair turns the client's loss repair (shield's LOSSY-1
// experiment, wg.EnableLossRepair) on or off. Trees without it build
// without the lossrepair tag: asking for it is then an error, so a fec=1 row
// can never silently run without repair.
func enableLossRepair(on bool) error {
	if on {
		return errors.New("fieldlab: this build has no client loss repair (build with -tags lossrepair on a tree that has wg.EnableLossRepair)")
	}
	return nil
}
