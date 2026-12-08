//go:build fieldlab

package wg

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// SetThrottleFastTrace makes the fast throttle path's sampler run and append every sample and decision to path, for
// the field lab's threshold work (never built into the app: the controller persists and logs nothing). The sampler
// then runs even with EnableFastThrottle off, deciding nothing.
func SetThrottleFastTrace(path string) {
	var mu sync.Mutex
	start := time.Now()
	fastTraceHook = func(event string, s fastSample, signature bool) {
		mu.Lock()
		defer mu.Unlock()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
		defer f.Close()
		fmt.Fprintf(f, "%.1f %s sent=%d lost=%d recv=%d miss=%d bytes=%d srtt=%d min=%d sig=%t\n", time.Since(start).Seconds(), event,
			s.sent, s.lost, s.received, s.missing, s.bytes, s.srtt.Milliseconds(), s.minRTT.Milliseconds(), signature)
	}
}
