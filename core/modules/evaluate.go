package modules

import (
	"fmt"
	"math"
)

// CaseResult is one case run on one version.
type CaseResult struct {
	Pass bool `json:"pass"`
	// Score is in [0, 1]; for a pass/fail check it is 1 or 0.
	Score float64 `json:"score"`
	// Output is a short Chinese description of what the version did.
	Output string `json:"output"`
}

func result(pass bool, output string) CaseResult {
	score := 0.0
	if pass {
		score = 1
	}
	return CaseResult{Pass: pass, Score: score, Output: output}
}

func roundScore(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	return math.Round(min(max(v, 0), 1)*100) / 100
}

// Comparison is ModulesEvaluate's JSON (SPEC11 §3.4), which drives the app's comparison card:
//
//	{"id":"domain-risk","title":"域名风险模型",
//	 "live":{"version":1,"label":"v1 · 使用中","passed":4,"total":8,"avgScore":0.63},
//	 "candidate":{"version":2,"label":"v2 · 候选","passed":6,"total":8,"avgScore":0.80},
//	 "deltaPoints":25,
//	 "cases":[{"name":"…","input":"…","required":true,
//	           "live":{"pass":false,"score":0.42,"output":"…"},
//	           "candidate":{"pass":true,"score":0.91,"output":"…"},
//	           "change":"fixed"}],
//	 "blocking":["必需用例「…」未通过"]}
//
// Without a candidate, "candidate" and every case's "candidate" and "change" are absent and deltaPoints is 0.
// change is "fixed" (fails live, passes candidate), "regressed", "unchanged-pass" or "unchanged-fail". deltaPoints
// is the candidate's pass percentage minus the live one's, each rounded to whole points. blocking is never null: it
// lists every required case the candidate fails, and activation is refused while it is not empty. Scores are
// rounded to two decimals.
type Comparison struct {
	ID          string           `json:"id"`
	Title       string           `json:"title"`
	Live        Column           `json:"live"`
	Candidate   *Column          `json:"candidate,omitempty"`
	DeltaPoints int              `json:"deltaPoints"`
	Cases       []CaseComparison `json:"cases"`
	Blocking    []string         `json:"blocking"`
}

// Column is one version's summary.
type Column struct {
	Version  int64   `json:"version"`
	Label    string  `json:"label"`
	Passed   int     `json:"passed"`
	Total    int     `json:"total"`
	AvgScore float64 `json:"avgScore"`
}

// CaseComparison is one case on both versions.
type CaseComparison struct {
	Name      string      `json:"name"`
	Input     string      `json:"input"`
	Required  bool        `json:"required"`
	Live      CaseResult  `json:"live"`
	Candidate *CaseResult `json:"candidate,omitempty"`
	Change    string      `json:"change,omitempty"`
}

// Case changes.
const (
	ChangeFixed         = "fixed"
	ChangeRegressed     = "regressed"
	ChangeUnchangedPass = "unchanged-pass"
	ChangeUnchangedFail = "unchanged-fail"
)

// version is one version of a module ready to run: its payload and its package's cases (none for a built-in).
type version struct {
	number  int64
	payload any
	cases   []Case
}

// unionCases returns the cases a comparison runs: the built-in invariant cases, then the candidate's, then the live
// version's, the first of each name winning, so no package can weaken a built-in case and a candidate must pass the
// cases the live version requires unless it redefines them.
func unionCases(def *definition, live, candidate *version) []Case {
	var out []Case
	seen := map[string]bool{}
	add := func(cases []Case) {
		for _, c := range cases {
			if !seen[c.Name] {
				seen[c.Name] = true
				out = append(out, c)
			}
		}
	}
	add(def.cases)
	if candidate != nil {
		add(candidate.cases)
	}
	add(live.cases)
	return out
}

// requiredCases returns the cases a version must pass to be used without a comparison (activation in the tunnel
// extension, re-verification at load): the built-in invariant cases and the package's own.
func requiredCases(def *definition, v *version) []Case {
	return unionCases(def, &version{}, v)
}

// failedRequired runs cases on v and returns the reasons of the required ones it fails.
func failedRequired(def *definition, v *version, cases []Case) []string {
	blocking := []string{}
	for _, c := range cases {
		if c.Required && !def.run(v.payload, c).Pass {
			blocking = append(blocking, fmt.Sprintf("必需用例「%s」未通过", c.Name))
		}
	}
	return blocking
}

// compare runs the union of cases on live and, when not nil, candidate.
func compare(def *definition, live, candidate *version) *Comparison {
	cases := unionCases(def, live, candidate)
	cmp := &Comparison{ID: def.id, Title: def.title, Cases: []CaseComparison{}, Blocking: []string{}}
	cmp.Live = Column{Version: live.number, Label: fmt.Sprintf("v%d · 使用中", live.number), Total: len(cases)}
	if candidate != nil {
		cmp.Candidate = &Column{Version: candidate.number, Label: fmt.Sprintf("v%d · 候选", candidate.number), Total: len(cases)}
	}
	var liveScore, candidateScore float64
	for _, c := range cases {
		row := CaseComparison{Name: c.Name, Input: c.Input, Required: c.Required, Live: def.run(live.payload, c)}
		if row.Live.Pass {
			cmp.Live.Passed++
		}
		liveScore += row.Live.Score
		if candidate != nil {
			r := def.run(candidate.payload, c)
			row.Candidate = &r
			if r.Pass {
				cmp.Candidate.Passed++
			} else if c.Required {
				cmp.Blocking = append(cmp.Blocking, fmt.Sprintf("必需用例「%s」未通过", c.Name))
			}
			candidateScore += r.Score
			switch {
			case !row.Live.Pass && r.Pass:
				row.Change = ChangeFixed
			case row.Live.Pass && !r.Pass:
				row.Change = ChangeRegressed
			case r.Pass:
				row.Change = ChangeUnchangedPass
			default:
				row.Change = ChangeUnchangedFail
			}
		}
		cmp.Cases = append(cmp.Cases, row)
	}
	if n := float64(len(cases)); n > 0 {
		cmp.Live.AvgScore = roundScore(liveScore / n)
		if candidate != nil {
			cmp.Candidate.AvgScore = roundScore(candidateScore / n)
			percent := func(passed int) int { return int(math.Round(100 * float64(passed) / n)) }
			cmp.DeltaPoints = percent(cmp.Candidate.Passed) - percent(cmp.Live.Passed)
		}
	}
	return cmp
}
