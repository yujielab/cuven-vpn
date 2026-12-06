//go:build advlab && sim && fieldlabcw && rel1a

package classify

import "github.com/yujielab/cuven-vpn/core/wg"

// The 握手合并 cell's switch: agile's REL-1a (claude/r16-agile, df99ab7 or later). Only trees that have it set rel1a.
func init() { enableCoalescing = wg.EnableCoalescing }
