//go:build fieldlab

package main

import "flag"

// The field lab (DESIGN18) runs its origin in the relay's own network namespace, at an address Rome's egress policy
// refuses (ROME-v1 §10.2). Builds with the fieldlab tag, and only those, can lift the policy for such a run; release
// builds have no such flag.
func init() {
	romeLabRegister = func(fs *flag.FlagSet, o *romeFlags) {
		fs.BoolVar(&o.labAllowPrivate, "rome-lab-allow-private", false,
			"field lab builds only: let Rome flows reach private and the relay's own addresses")
	}
}
