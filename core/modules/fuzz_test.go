package modules

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// FuzzThrottlePayload feeds arbitrary rule.json and plan.json to the throttle loader: it never panics, and whatever
// it accepts keeps the fixed bounds (a plan the controller accepts, no remedy on a clean path, minLost in range).
func FuzzThrottlePayload(f *testing.F) {
	params, _ := EncodeThrottleParams(wg.DefaultThrottleParams())
	rule, _ := EncodeThrottleRule(10)
	plan, _ := EncodeRemedyPlan(testPlan())
	f.Add(rule, plan)
	f.Add([]byte(`{"minLost":0}`), []byte(`{"v":1,"cells":[{"class":"clean","gain":"any","order":["tcp"],"returnSeconds":0}]}`))
	f.Add([]byte(`{}`), []byte(`{"v":1,"cells":[{"class":"held","gain":"low","order":["hop","port","tcp"],"returnSeconds":600}]}`))
	f.Fuzz(func(t *testing.T, rule, plan []byte) {
		payload, err := loadThrottle(map[string][]byte{"params.json": params, "rule.json": rule, "plan.json": plan})
		if err != nil {
			return
		}
		p := payload.(wg.ThrottleParams)
		if p.MinLost < minLostMin || p.MinLost > minLostMax || p.Plan == nil || p.CheckPlan() != nil {
			t.Fatalf("accepted %+v", p)
		}
		for _, c := range p.Plan.Cells {
			if c.Class == wg.ClassClean && len(c.Order) > 0 {
				t.Fatal("a remedy on a clean path")
			}
		}
	})
}

// FuzzParsePackage: ParsePackage never panics, and a package it accepts re-encodes to a package it accepts.
func FuzzParsePackage(f *testing.F) {
	files := map[string][]byte{}
	params, _ := EncodeThrottleParams(wg.DefaultThrottleParams())
	files["params.json"] = params
	files["rule.json"], _ = EncodeThrottleRule(10)
	p, _ := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, files,
		[]Case{{Name: "a", Expect: expectClean, Site: CaseSiteApp, Window: &WindowCase{Sent: 1, Received: 1}}})
	data, _ := EncodePackage(p)
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePackage(data)
		if err != nil {
			return
		}
		again, err := EncodePackage(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePackage(again); err != nil {
			t.Fatalf("re-encoded package refused: %v", err)
		}
	})
}
