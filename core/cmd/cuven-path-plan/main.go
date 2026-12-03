// Command cuven-path-plan solves the D12-U8 remedy table (pathclass.Solve) on the spread scenario library, reports
// its expected cost per belief cell and on held-out scenarios against today's order, and writes the throttle
// module's plan.json (BoundsVersion 2) to -out.
//
//	cuven-path-plan [-out plan.json] [-hop]
//
// -hop solves for relays that grant endpoint hopping (D15-I8). The plan ships only as part of a signed throttle
// module (EXP) and only if it beats today's order on held-out scenarios; the built-in stays today's order.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/yujielab/cuven-vpn/core/modules"
	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func main() {
	out := flag.String("out", "", "write plan.json here")
	hop := flag.Bool("hop", false, "the relay grants endpoint hopping")
	flag.Parse()
	tl := pathclass.DefaultTimeline()
	tl.HopAvailable = *hop
	cells := pathclass.Solve(pathclass.Spread(pathclass.Library(), 200, 1), tl)
	plan := &wg.RemedyPlan{}
	for _, c := range cells {
		fmt.Printf("%-8s %-5s %-14s return %-6v %6.1f s/h (today %6.1f)\n", c.Class, c.Gain, "["+strings.Join(c.Choice.Order, " ")+"]", c.Choice.Return, c.Cost, c.TodayCost)
		cell := wg.RemedyCell{Class: wg.PathClass(c.Class), Gain: wg.GainLevel(c.Gain), Order: []wg.Remedy{}, Return: c.Choice.Return}
		for _, r := range c.Choice.Order {
			cell.Order = append(cell.Order, wg.Remedy(r))
		}
		plan.Cells = append(plan.Cells, cell)
	}
	planCost, todayCost := pathclass.EvaluatePlan(cells, pathclass.Spread(pathclass.Library(), 500, 7), tl)
	fmt.Printf("held out: plan %.1f s/h on the slower carrier, today's order %.1f s/h\n", planCost, todayCost)
	params := wg.DefaultThrottleParams()
	params.Plan = plan
	if err := params.CheckPlan(); err != nil {
		fail(err)
	}
	if *out == "" {
		return
	}
	if planCost >= todayCost {
		fail(fmt.Errorf("the plan does not beat today's order; not written"))
	}
	data, err := modules.EncodeRemedyPlan(plan)
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cuven-path-plan:", err)
	os.Exit(1)
}
