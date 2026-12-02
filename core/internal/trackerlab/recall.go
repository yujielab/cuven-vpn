//go:build trackerlab

package trackerlab

import "sort"

// Flow is one observed collection flow: the host an SDK of vendor sent data to (from the SDK harness, DESIGN13
// §3.2 2b).
type Flow struct {
	Vendor string `json:"vendor"`
	Host   string `json:"host"`
}

// RecallReport is oracle (i): the share of observed collection flows the catalogue blocks, for all vendors and for
// the held-out ones apart.
type RecallReport struct {
	Flows, Covered               int
	HeldOutFlows, HeldOutCovered int
	Missed                       []Flow
}

// Recall reports which flows the catalogue covers. heldOut names the vendors kept out of candidate mining.
func Recall(c *Catalog, flows []Flow, heldOut map[string]bool) RecallReport {
	var r RecallReport
	for _, f := range flows {
		hit := Blocks(c, f.Host)
		r.Flows++
		if heldOut[f.Vendor] {
			r.HeldOutFlows++
		}
		if hit != 0 {
			r.Covered++
			if heldOut[f.Vendor] {
				r.HeldOutCovered++
			}
		} else {
			r.Missed = append(r.Missed, f)
		}
	}
	sort.Slice(r.Missed, func(i, j int) bool { return r.Missed[i].Host < r.Missed[j].Host })
	return r
}

// Blocks returns the id of the service whose suffix covers host, or 0.
func Blocks(c *Catalog, host string) uint16 {
	for _, s := range c.Services {
		for _, suffix := range s.Suffixes {
			if covers(suffix, host) {
				return s.ID
			}
		}
	}
	return 0
}

// Reachability is oracle (iii): of the well-known apex domains (and their www names), how many the catalogue
// leaves reachable, and which never-block names it covers (must be none).
func Reachability(c *Catalog, apexes []string, never *NeverList) (reachable int, blocked []string, neverCovered []string) {
	for _, apex := range apexes {
		if Blocks(c, apex) != 0 || Blocks(c, "www."+apex) != 0 {
			blocked = append(blocked, apex)
			continue
		}
		reachable++
	}
	if never != nil {
		for _, n := range never.Entries {
			if Blocks(c, n.Name) != 0 {
				neverCovered = append(neverCovered, n.Name)
			}
		}
	}
	return reachable, blocked, neverCovered
}
