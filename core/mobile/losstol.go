package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// r17-losscc: the loss-tolerant controller (core/internal/cc/losstol) registers as 自动's "losstol" lossy-long
// uploader, selected with SetLossyUploader("losstol") and 自动's default (ccLossyLong).
func init() { ccLossTol = int64(wg.TunnelCCLossTol) }
