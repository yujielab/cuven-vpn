//go:build hibdebug

package wg

import (
	"fmt"
	"os"
	"time"
)

// hibDebug traces hibernation events to stderr in a lab build (-tags hibdebug) when CUVEN_HIB_DEBUG is set.
var hibDebug = os.Getenv("CUVEN_HIB_DEBUG") != ""

func dbg(format string, args ...any) {
	if hibDebug {
		fmt.Fprintf(os.Stderr, time.Now().Format("05.000 ")+format+"\n", args...)
	}
}
