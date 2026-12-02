// Package mobileexempt is the app's gomobile API for 例外网络 (domain exemptions): the same validator and
// rule canonicalization the tunnel extension applies, so the app can explain a rejected rule before saving it.
// It is bound into the app-only CuvenEnroll framework. Nothing here logs a name.
package mobileexempt

import (
	"encoding/json"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/internal/quiet"
)

// checkResult is Check's JSON.
type checkResult struct {
	Domain string     `json:"domain"`
	Exact  bool       `json:"exact"`
	Code   names.Code `json:"code"`
}

// Check normalizes one rule as the user typed or pasted it (a name, a URL, "*.name") and checks it. exact asks
// for the name alone rather than the name and its subdomains; a "*." prefix overrides it. serverHostsJSON is a JSON
// array of the VPN servers' host names, which no rule may cover. It returns
// {"domain":"…","exact":…,"code":"ok"} or, for a rule that can never be added, the code of the reason.
func Check(input string, exact bool, serverHostsJSON string) string {
	quiet.Silence()
	var servers []string
	_ = json.Unmarshal([]byte(serverHostsJSON), &servers)
	name, exact, code := names.CheckInput(input, exact, servers)
	data, err := json.Marshal(checkResult{Domain: name, Exact: exact, Code: code})
	if err != nil {
		return `{"domain":"","exact":false,"code":"invalid"}`
	}
	return string(data)
}

// Canonical takes a JSON array of rules ([{"domain":"…","exact":…}]) and returns the canonical array: rules that
// fail Check dropped, duplicates and rules another rule covers removed, sorted by domain, at most 200.
func Canonical(rulesJSON string, serverHostsJSON string) string {
	quiet.Silence()
	var rules []names.Rule
	var servers []string
	_ = json.Unmarshal([]byte(serverHostsJSON), &servers)
	if len(rulesJSON) > 1<<20 || json.Unmarshal([]byte(rulesJSON), &rules) != nil {
		return "[]"
	}
	valid := make([]names.Rule, 0, len(rules))
	for _, rule := range rules {
		name, _, code := names.Normalize(rule.Domain)
		if code != names.OK || names.Check(name, rule.Exact, servers) != names.OK {
			continue
		}
		valid = append(valid, names.Rule{Domain: name, Exact: rule.Exact})
	}
	canonical := names.Canonical(valid)
	if len(canonical) > names.MaxRules {
		canonical = canonical[:names.MaxRules]
	}
	data, err := json.Marshal(canonical)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// Main returns the registrable domain a name groups under ("api.bank.example.com" → "example.com"), or the name.
func Main(name string) string {
	quiet.Silence()
	normalized, _, code := names.Normalize(name)
	if code != names.OK {
		return name
	}
	return names.Main(normalized)
}

// Clean turns a capture result into rule candidates (DESIGN6-capture §6). inputJSON is
// {"obs":[…capture observations…],"rules":[…rules in effect…],"serverHosts":[…]}; the reply is the cleaner's JSON
// output, or {"v":1,"candidates":[],"ignored":0,…} for malformed input.
func Clean(inputJSON string) string {
	quiet.Silence()
	var input clean.Input
	if len(inputJSON) > 2<<20 || json.Unmarshal([]byte(inputJSON), &input) != nil {
		input = clean.Input{}
	}
	data, err := json.Marshal(clean.Run(input))
	if err != nil {
		return `{"v":1,"candidates":[]}`
	}
	return string(data)
}

// riskResult is Risk's JSON.
type riskResult struct {
	Flags            []clean.Flag `json:"flags"`
	ModelUnavailable bool         `json:"modelUnavailable,omitempty"`
}

// Risk returns the advisory risk flags of one rule as the user typed it or as it is saved
// ({"flags":[{"code":"dga","detail":"bigramNLL"},…]}), so 例外网络 can warn at manual entry and on saved rules as
// it does for captured candidates. modelUnavailable is set when the random-name check is off. Flags never block.
func Risk(input string, exact bool) string {
	quiet.Silence()
	name, exact, code := names.CheckInput(input, exact, nil)
	result := riskResult{Flags: []clean.Flag{}}
	if code == names.OK {
		flags, available := clean.RuleRisks(name, exact)
		if flags != nil {
			result.Flags = flags
		}
		result.ModelUnavailable = !available
	}
	data, err := json.Marshal(result)
	if err != nil {
		return `{"flags":[]}`
	}
	return string(data)
}
