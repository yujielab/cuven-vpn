package cuventransport

import (
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

func bbr3NewQUICForTest() congestion.Controller { return bbr3.NewQUIC() }
