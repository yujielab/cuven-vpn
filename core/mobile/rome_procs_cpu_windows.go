package mobile

import "time"

// processCPU has no meter here: the procs=auto governor then never promotes or demotes (it stays on one P).
func processCPU() time.Duration { return 0 }
