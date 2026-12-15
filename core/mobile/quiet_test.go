package mobile

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet/quiettest"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestQuietAtEveryEntry checks DESIGN13 H1 for CuvenCore: every exported entry begins with quiet(), and after each
// one, called with the loggers pointed back at stderr, log.Writer() == io.Discard, gVisor's logger discards and the
// quic-go fork is silenced. A new exported entry fails this test until it calls quiet() and gets a line here.
func TestQuietAtEveryEntry(t *testing.T) {
	useTestModules(t, nil, modulesTestNow)
	savedHint, savedNetwork, savedCost := lastHint.Load(), networkIdentity.Load(), pathCost.Load()
	// The entries below set process-wide switches; the ones another test reads go back to what they were.
	savedSpeculative, savedGranted := wg.SpeculativeFirstFlight(), relayGrantedSpeculative.Load()
	t.Cleanup(func() {
		lastHint.Store(savedHint)
		pathCost.Store(savedCost)
		networkIdentity.Store(savedNetwork)
		wg.SetSpeculativeFirstFlight(savedSpeculative)
		relayGrantedSpeculative.Store(savedGranted)
	})
	const bypassConfig = `{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`
	newBypass := func() *Bypass {
		b, err := NewBypass(bypassConfig)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	newShield := func() *Shield {
		s, err := NewShield(`{"mode":"standard"}`)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	shared := newBypass()
	t.Cleanup(shared.Close)
	engine := NewEngine()
	t.Cleanup(engine.Stop)
	const resolverConfig = `{"stage":"serve","mode":"smart","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2"}`
	newResolver := func() *Resolver {
		r, err := NewResolver(resolverConfig)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	sharedResolver := newResolver()
	t.Cleanup(sharedResolver.Close)

	quiettest.Run(t, ".", map[string]func(){
		"NewEngine":                        func() { NewEngine().Stop() },
		"Engine.SetObfuscationLevel":       func() { _ = NewEngine().SetObfuscationLevel(1) },
		"Engine.SetAlternateEndpoints":     func() { _ = NewEngine().SetAlternateEndpoints("") },
		"Engine.LearnedAlternateEndpoints": func() { _, _ = NewEngine().LearnedAlternateEndpoints() },
		"Engine.RelayCoverLevel":           func() { engine.RelayCoverLevel() },
		"Engine.SetTransportPreference": func() {
			_ = NewEngine().SetTransportPreference(transportAuto)
		},
		"Engine.Start": func() { _ = NewEngine().Start("192.0.2.1:443", "", "", "", -1, 1280, false, false, false) },
		"Engine.StartWireGuard": func() {
			_ = NewEngine().StartWireGuard("192.0.2.1:443", "", "", "", "", 1280, false, false, true, "", "not a pin", 0)
		},
		"Engine.WriteBatch":           func() { _ = engine.WriteBatch(nil) },
		"Engine.ReadBatch":            func() { _, _ = engine.ReadBatch() },
		"Engine.Stop":                 func() { NewEngine().Stop() },
		"Engine.IdleSeconds":          func() { engine.IdleSeconds() },
		"Engine.Sleep":                func() { engine.Sleep() },
		"Engine.Wake":                 func() { engine.Wake() },
		"Engine.SetWakeRedial":        func() { engine.SetWakeRedial(false) },
		"Engine.SetSmartCarrier":      func() { engine.SetSmartCarrier(true) },
		"SetLossyUploader":            func() { SetLossyUploader("bbr1") },
		"Engine.SetCarrierPreference": func() { engine.SetCarrierPreference("auto") },
		"Engine.CarrierPreference":    func() { engine.CarrierPreference() },
		"SetCarrierSwitch":            func() { SetCarrierSwitch(true, true) },
		"SetFlowFairQueue":            func() { SetFlowFairQueue(true) },
		"SetTCPTermOptimistic":        func() { SetTCPTermOptimistic(true) },
		"SetTCPTermEarlyWindow":       func() { SetTCPTermEarlyWindow(true) },
		"SetSpeculativeFirstFlight":   func() { SetSpeculativeFirstFlight(false) },
		"SetRelayGrantedSpeculative":  func() { SetRelayGrantedSpeculative(false) },
		"SetSolomonMode":              func() { _ = SetSolomonMode("") },
		"Engine.RelayGrantedSpeculative": func() {
			engine.RelayGrantedSpeculative()
		},
		"Engine.PathAtRisk":      func() { engine.PathAtRisk() },
		"SetIdleQuiet":           func() { SetIdleQuiet(true) },
		"SetSleepTrim":           func() { SetSleepTrim(true) },
		"Engine.NetworkChanged":  func() { engine.NetworkChanged(true, "en0", 1, 1, 4) },
		"Engine.PathCostChanged": func() { engine.PathCostChanged(0) },
		"Engine.SetTunnelCC":     func() { _ = NewEngine().SetTunnelCC(0) },
		"Engine.CheckConnection": func() {
			engine.CheckConnection()
		},
		"Engine.Stats":              func() { engine.Stats() },
		"Engine.StartRome":          func() { _ = engine.StartRome("", 1280, false, false) },
		"Engine.SetRomeTickets":     func() { engine.SetRomeTickets(nil) },
		"Engine.RomeTickets":        func() { _ = engine.RomeTickets() },
		"Engine.SetSolomonParams":   func() { _ = engine.SetSolomonParams("", "", "", "", "", 1280, false, false, false, "", "", 0) },
		"Engine.SetRomeLink":        func() { _ = engine.SetRomeLink("", false) },
		"Engine.SwitchProtocol":     func() { _ = engine.SwitchProtocol("x") },
		"Engine.ProtocolState":      func() { _ = engine.ProtocolState() },
		"RomeLinkSummary":           func() { _, _ = RomeLinkSummary("") },
		"SetRomeExperiments":        func() { SetRomeExperiments("") },
		"Engine.CarrierPriorRecord": func() { NewEngine().CarrierPriorRecord("") },
		"GCArmStats":                func() { _ = GCArmStats() },
		"LastPanic":                 func() { _ = LastPanic() },
		"SetGCArm":                  func() { SetGCArm(0) },
		"ReadMemory":                func() { ReadMemory() },
		"SetNetworkIdentity":        func() { SetNetworkIdentity("") },
		"CarrierPriorApply":         func() { CarrierPriorApply("") },

		"NewBypass":             func() { _, _ = NewBypass("not json") },
		"Bypass.Capture":        func() { shared.Capture(`{"v":1,"op":"status"}`) },
		"Bypass.SetRules":       func() { _ = shared.SetRules("not json") },
		"Bypass.RuleCount":      func() { shared.RuleCount() },
		"Bypass.Revision":       func() { shared.Revision() },
		"Bypass.HasRules":       func() { shared.HasRules() },
		"Bypass.Attach":         func() { shared.Attach(nil) },
		"Bypass.Detach":         func() { shared.Detach() },
		"Bypass.NetworkChanged": func() { shared.NetworkChanged(true, "en0", 1, 1, 4) },
		"Bypass.WriteBatch":     func() { _ = shared.WriteBatch([]byte{0}) },
		"Bypass.ReadBatch": func() {
			b := newBypass()
			b.Close()
			_, _ = b.ReadBatch()
		},
		"Bypass.StatsJSON": func() { shared.StatsJSON() },
		"Bypass.SetShield": func() { shared.SetShield(nil) },

		"NewShield":           func() { _, _ = NewShield("not json") },
		"Engine.SetShield":    func() { NewEngine().SetShield(nil) },
		"Shield.ReadBatch":    func() { s := newShield(); s.Close(); _, _ = s.ReadBatch() },
		"Shield.Control":      func() { _, _ = newShield().Control("not json") },
		"Shield.StatsJSON":    func() { newShield().StatsJSON() },
		"Shield.RecentJSON":   func() { newShield().RecentJSON() },
		"Shield.Close":        func() { newShield().Close() },
		"Shield.ServicesJSON": func() { newShield().ServicesJSON() },
		"TrackerServicesJSON": func() { TrackerServicesJSON() },
		"TunnelMTU":           func() { TunnelMTU(ProtocolRome) },

		"NewLeakCheck":               func() { _, _ = NewLeakCheck("not json") },
		"LeakCheck.Control":          func() { (&LeakCheck{closed: true}).Control() },
		"LeakCheck.Test":             func() { _, _ = (&LeakCheck{}).Test() },
		"LeakCheck.StartTransition":  func() { _ = (&LeakCheck{}).StartTransition("x") },
		"LeakCheck.FinishTransition": func() { _, _ = (&LeakCheck{}).FinishTransition() },
		"LeakCheck.NetworkChanged":   func() { (&LeakCheck{}).NetworkChanged() },
		"LeakCheck.Close":            func() { (&LeakCheck{}).Close() },
		"Bypass.Close":               func() { newBypass().Close() },

		"ExperimentalList": func() { ExperimentalList() },
		"ExperimentalSet":  func() { ExperimentalSet("", "", "") },

		"Engine.SetSessionTickets": func() { engine.SetSessionTickets(nil) },
		"Engine.SessionTickets":    func() { engine.SessionTickets() },

		"ModulesInit":               func() { _ = ModulesInit("") },
		"ModulesList":               func() { ModulesList() },
		"ModulesCheckIndex":         func() { _, _ = ModulesCheckIndex(nil, nil) },
		"ModulesStage":              func() { _ = ModulesStage("no-such-module", 2, nil) },
		"ModulesEvaluate":           func() { _, _ = ModulesEvaluate("no-such-module", 1) },
		"ModulesActivate":           func() { _ = ModulesActivate("no-such-module", 2) },
		"ModulesRollback":           func() { _ = ModulesRollback("no-such-module") },
		"ModulesHistory":            func() { ModulesHistory() },
		"ModulesExportForExtension": func() { _, _ = ModulesExportForExtension() },
		"ModulesImport":             func() { _ = ModulesImport(nil) },
		"ModulesImportWithFloor":    func() { _, _ = ModulesImportWithFloor(nil, 0) },
		"ModulesSourceDefault":      func() { ModulesSourceDefault() },
		"ModulesTransferManifest":   func() { _, _ = ModulesTransferManifest(nil, 1) },
		"ModulesImportBegin":        func() { _ = ModulesImportBegin(nil) },
		"ModulesImportChunk":        func() { _ = ModulesImportChunk(nil) },
		"ModulesImportCommit":       func() { _, _ = ModulesImportCommit(0) },
		"ModulesImportUnavailable":  func() { ModulesImportUnavailable("locked") },

		"Engine.SetResolverAddresses": func() { _ = NewEngine().SetResolverAddresses("198.19.255.53", "") },
		"Engine.SetDialFirst":         func() { NewEngine().SetDialFirst(true) },
		"NewResolver":                 func() { _, _ = NewResolver("not json") },
		"Resolver.Attach":             func() { sharedResolver.Attach(nil) },
		"Resolver.Detach":             func() { sharedResolver.Detach() },
		"Resolver.AttachExemptions":   func() { sharedResolver.AttachExemptions(nil) },
		"Resolver.NetworkChanged":     func() { sharedResolver.NetworkChanged() },
		"Resolver.StatsJSON":          func() { sharedResolver.StatsJSON() },
		"Resolver.DoHKeyExchange":     func() { sharedResolver.DoHKeyExchange() },
		"Resolver.ReadBatch": func() {
			r := newResolver()
			r.Close()
			_, _ = r.ReadBatch()
		},
		"Resolver.Close": func() { newResolver().Close() },
	})
}
