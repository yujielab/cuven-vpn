package modules

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestRegistration checks the kinds' self-registration against the slots of core/REGISTRY.md: today's four modules
// in today's order, every slot with its own order key, and the extension flag agreeing with the site.
func TestRegistration(t *testing.T) {
	if want := []string{Shaper, Sulfur, DomainRisk, ExemptionGuard, Throttle}; !slices.Equal(moduleOrder, want) {
		t.Fatalf("module order %v, want %v", moduleOrder, want)
	}
	if len(definitions) != len(moduleOrder) {
		t.Fatalf("%d definitions for %d ids", len(definitions), len(moduleOrder))
	}
	orders := map[int]string{}
	for id, s := range slots {
		if other, dup := orders[s.order]; dup {
			t.Fatalf("%s and %s share order key %d", id, other, s.order)
		}
		orders[s.order] = id
		if !idPattern.MatchString(id) {
			t.Fatalf("slot id %q is not a valid module id", id)
		}
		if (s.site == SiteApp) != (s.capKiB == 0) {
			t.Fatalf("%s: site %s with cap %d KiB", id, s.site, s.capKiB)
		}
	}
	for _, r := range Registered() {
		def := definitions[r.ID]
		if def.builtinVersion != 1 || r.BuiltinVersion != 1 {
			t.Fatalf("%s: built-in version %d, want 1 (as before per-definition versions)", r.ID, def.builtinVersion)
		}
		if def.extension != (r.Site != SiteApp) {
			t.Fatalf("%s: extension %v at site %s", r.ID, def.extension, r.Site)
		}
	}
	if len(Reserved()) != len(slots) || !slices.IsSortedFunc(Reserved(), func(a, b Registration) int { return a.Order - b.Order }) {
		t.Fatal("Reserved is not every slot in order")
	}
}

// TestRegisterRefuses checks every refusal of register, on a copy of the package state.
func TestRegisterRefuses(t *testing.T) {
	savedDefinitions, savedOrder := definitions, moduleOrder
	t.Cleanup(func() { definitions, moduleOrder = savedDefinitions, savedOrder })
	fresh := func() {
		definitions = map[string]*definition{}
		moduleOrder = nil
	}
	panics := func(def *definition) (message string) {
		defer func() { message = fmt.Sprint(recover()) }()
		register(def)
		return ""
	}
	fresh()
	for name, def := range map[string]*definition{
		"unknown id":  {id: "no-such-module", kind: KindModel, builtinVersion: 1},
		"wrong kind":  {id: Throttle, kind: KindModel, extension: true, builtinVersion: 1},
		"wrong site":  {id: DomainRisk, kind: KindModel, extension: true, builtinVersion: 1},
		"no built-in": {id: Throttle, kind: KindParams, extension: true},
	} {
		if message := panics(def); message == "<nil>" {
			t.Errorf("%s: registered", name)
		}
	}
	// Registration order does not matter: the order keys decide.
	for _, def := range []*definition{throttleDefinition(), shaperDefinition(), sulfurDefinition(), guardDefinition(), domainRiskDefinition()} {
		register(def)
	}
	if !slices.Equal(moduleOrder, savedOrder) {
		t.Fatalf("order %v, want %v", moduleOrder, savedOrder)
	}
	if message := panics(throttleDefinition()); !strings.Contains(message, "twice") {
		t.Fatalf("second registration: %q", message)
	}
}

// TestPerDefinitionBuiltinVersion runs a registry whose throttle module has built-in version 2: ModulesList reports
// it, a package of version 2 is refused as the built-in one, and a fallback returns to version 2.
func TestPerDefinitionBuiltinVersion(t *testing.T) {
	resetConsumers(t)
	def := definitions[Throttle]
	def.builtinVersion = 2
	t.Cleanup(func() { def.builtinVersion = 1 })

	pub := newPublisher(t)
	good := pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	index, sig := pub.publish()
	r := openRegistry(t, pub)
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	entry := listLegacy(r)[3]
	if entry.BuiltinVersion != 2 || entry.ActiveVersion != 2 || entry.Status != StatusBuiltin || entry.Reason != "" {
		t.Fatalf("throttle entry %+v", entry)
	}
	if shaper := listLegacy(r)[0]; shaper.BuiltinVersion != 1 {
		t.Fatalf("shaper entry %+v", shaper)
	}
	if err := r.Stage(Throttle, 2, good); !errors.Is(err, ErrBuiltin) {
		t.Fatalf("staging the built-in version: %v", err)
	}
	// A blob that carries version 2 cannot replace the built-in version 2 either.
	blob, _ := json.Marshal(exportBlob{V: 1, Indexes: []exportIndex{{Index: index, Sig: sig}}, Packages: []exportModule{{Index: 0, Data: good}}})
	if err := r.Import(blob); err == nil {
		t.Fatal("imported a package at the built-in version")
	}
	entry = listLegacy(r)[3]
	if entry.Status != StatusFallback || entry.ActiveVersion != 2 || entry.Reason != ErrBuiltin.Code || !strings.Contains(entry.Notice, "内置 v2") {
		t.Fatalf("fallback entry %+v", entry)
	}
}

// TestReasonOf checks the reason vocabulary: a refusal's code, or ReasonVerify.
func TestReasonOf(t *testing.T) {
	for err, want := range map[error]string{
		ErrHash:                                 "hash",
		ErrBounds.with("detail"):                "bounds",
		requiredCaseError("x"):                  "requiredCase",
		errors.New("plain"):                     ReasonVerify,
		fmt.Errorf("wrapped: %w", ErrSignature): "signature",
	} {
		if got := reasonOf(err); got != want {
			t.Errorf("reasonOf(%v) = %q, want %q", err, got, want)
		}
	}
}

// TestBuiltinPayloadsFitExtensionCaps checks today's published built-in payloads against the extension caps of the
// registry, which W2 starts to enforce: every module the extension carries fits its cap, and all of them fit the
// extension total.
func TestBuiltinPayloadsFitExtensionCaps(t *testing.T) {
	total := 0
	for _, r := range Registered() {
		if r.Site == SiteApp || r.ID == Sulfur {
			// Sulfur's built-in v1 has no package of its own; TestSulfurBuiltinsPack packs its heads.
			continue
		}
		p, err := ParsePackage(repoFile(t, fmt.Sprintf("modules/packages/%s-%d.json", r.ID, r.BuiltinVersion)))
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for _, data := range p.payload() {
			size += len(data)
		}
		if size > r.CapKiB<<10 {
			t.Errorf("%s: built-in payload %d bytes, cap %d KiB", r.ID, size, r.CapKiB)
		}
		t.Logf("%s: %d bytes of %d KiB", r.ID, size, r.CapKiB)
		total += size
	}
	if total > ExtensionTotalInflated {
		t.Fatalf("extension payloads %d bytes, total cap %d", total, ExtensionTotalInflated)
	}
}
