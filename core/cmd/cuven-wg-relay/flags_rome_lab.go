//go:build fieldlab

package main

import (
	"errors"
	"flag"
	"log"
	"os"
	"runtime/pprof"
	"strings"
	"time"
)

// The field lab (DESIGN18) runs its origin in the relay's own network namespace, at an address Rome's egress policy
// refuses (ROME-v1 §10.2). Builds with the fieldlab tag, and only those, can lift the policy for such a run; release
// builds have no such flag.
func init() {
	romeLabRegister = func(fs *flag.FlagSet, o *romeFlags) {
		fs.BoolVar(&o.labAllowPrivate, "rome-lab-allow-private", false,
			"field lab builds only: let Rome flows reach private and the relay's own addresses")
		fs.Func("lab-cpuprofile", "field lab builds only: FILE,SECONDS writes a CPU profile of the first SECONDS to FILE",
			startLabProfile)
	}
}

// startLabProfile profiles the relay's CPU for a while: "FILE,SECONDS".
func startLabProfile(v string) error {
	file, secs, ok := strings.Cut(v, ",")
	d, err := time.ParseDuration(secs + "s")
	if !ok || err != nil || d <= 0 {
		return errors.New("want FILE,SECONDS")
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		f.Close()
		return err
	}
	time.AfterFunc(d, func() {
		pprof.StopCPUProfile()
		if err := f.Close(); err != nil {
			log.Printf("lab-cpuprofile: %v", err)
		}
	})
	return nil
}
