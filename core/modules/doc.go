// Package modules makes the replaceable security components and neural networks of Cuven modular (SPEC11 §3):
// signed, versioned data packages that the app downloads only when the user taps 检查更新, evaluates against the
// version in use, and activates only within fixed bounds. A module is data only (model weights, lists,
// parameters), never code.
//
// # Modules
//
//	id               title              kind     payload files                                  used in
//	shaper           报文大小整形表      model    channel.cvch, v1 model.json (core/shaping)     extension
//	domain-risk      域名风险模型        model    model.bin + confusables, dynamic, system,       app
//	                                             trackers, wellknown .txt (core/exempt/clean)
//	exemption-guard  例外网络防护名单    ruleset  ipecho, pathtenants, resolvers, special, stun,  app and extension
//	                                             tenants, wildcardip .txt (core/exempt/names)
//	throttle         限速检测参数        params   params.json (core/wg ThrottleParams)            extension
//	sulfur           Cuven Sulfur        model    names-* (domain-risk's files) and throttle-*      both (per head)
//	                                             (throttle's files); see kind_sulfur.go
//
// Cuven Sulfur packs the domain-risk and throttle payloads as heads of one module: one package, one version, one
// update. Each head keeps its own files, site, cap, bounds and cases (a window case runs on the throttle head, a bare
// domain on the names head, in the app only). Its built-in v1 has no payload: it names the legacy versions in use,
// which keep working exactly as before. While a Sulfur version above 1 is active its heads supersede domain-risk and
// throttle (ListEntry.SupersededBy); a rollback or a fallback re-applies them. The extension checks the whole
// package's signature and hash but decodes only the throttle head.
//
// The embedded payloads are each module's built-in version (version 1 for all four today) and stay compiled in; with
// no module active, behaviour is exactly as before. The published index lists the same bytes as version 1, so a check reports that
// everything is up to date. The fixed security components (certificate pinning, envelope v3, post-quantum key
// exchange, fail-closed, always-blocked addresses, prevent bypass, LAN blocking, cover traffic) are listed with
// kind "fixed" and cannot be replaced.
//
// # Registration
//
// Each module's kind file registers its definition from init (register), under the module's slot in the module
// registry of core/REGISTRY.md: its kind, its site (app, ext or both), its order key, which orders ModulesList and the
// exports, and its extension cap. Only ids with a slot can register, so a new module adds its kind file and never
// edits the definitions, the order or the fixed components. Every definition has its own built-in version
// (builtinVersion): ModulesList reports it, a fallback returns to it, and a package at or below it is refused as the
// built-in one (ErrBuiltin).
//
// # Trust
//
// index.json lists the published packages: {"v":1,"seq":N,"issued":RFC3339,"expires":RFC3339,"modules":[{"id",
// "version","title","kind","notes","file":"packages/<name>","size","sha256","minCore","cases","requiredCases"}]}.
// index.json.sig is {"v":1,"key":"<key id>","sig":"<base64>"}: a detached Ed25519 signature over the exact bytes of
// index.json by one of the keys pinned in trust.go (key id: the first 8 bytes of the public key's SHA-256, in hex).
// The registry refuses an index signed by an unknown key, an index past expires, an index whose seq is below the
// last accepted one (and one with the same seq but different bytes), an index over 256 KB and a package over 8 MB.
// A package's SHA-256 and size must match its entry in the accepted index. Expiry limits only the acceptance of a
// new index and the staging of new packages: an activated package stays valid after its index expires, so modules
// never silently drop back to built-in a year later.
//
// # Packages
//
// A package (cuven-module pack) is JSON: {"format":"cuven-module","v":1,"manifest":{"id","version","title","kind",
// "notes","bounds"},"files":[{"name","sha256","data":"<base64>"}],"cases":[…]}, files sorted by name. It is parsed
// strictly: unknown fields, trailing data, a file the module does not define or a missing one are refused. bounds
// is the BoundsVersion it was built for; a larger one needs a newer app.
//
// # BoundsVersion 2 (N8a)
//
// BoundsVersion is per module: each kind file declares the highest version it accepts (definition.bounds), and the
// index entry's minCore follows the package's bounds (MinCoreFor: 2 from bounds 2), so an older app is never offered
// a package it would refuse. Bounds 2 adds, per module:
//
//   - per-bounds payload formats (definition.filesV2): a bounds-2 shaper package carries channel.cvch, the provable
//     channel's tables (core/shaping/channel; structural check = the safety proof, re-run on the device as the proof
//     "post-processing of the default draw"), instead of the v1 network's model.json; apps before minCore 2 keep
//     the v1 package;
//   - optional payload files (definition.optional): the throttle module's rule.json ({"minLost": 5–50}, TR1) and
//     plan.json (the D12-U8 remedy table: {"v":1,"cells":[{"class","gain","order":["port","hop","tcp"],
//     "returnSeconds"}]}; at most one cell per class and gain level, each remedy at most once, no remedy at all for
//     the clean class, return delays 0 or within the verdict life and maximum);
//   - case sites (Case.Site, ROADMAP16 decision 29): "app" cases are heavy and run only in the app, at evaluation
//     and activation; the signed hash binds the bytes they evaluated, so re-verification at load, rollback and the
//     extension's import run only the "both" cases;
//   - proof digests (Manifest.Proofs): every proof a module requires of a file it carries, bound to the file's
//     exact bytes by ProofDigest; cheap claims are re-run on the device, heavy ones rest on the signed binding.
//
// Caps (core/REGISTRY.md §7): an extension module's inflated payload must fit its cap (shaper 56 KiB, throttle 32,
// exemption-guard 64, …), checked whenever a package is parsed, so at packing, staging, activation and import; the
// export and the import also keep the extension's total of 4 MiB inflated.
//
// Seq anti-rollback in the extension: the export carries the app's last accepted index as its head, and the
// extension keeps a floor of its own (Registry.ImportWithFloor, mobile.ModulesImportWithFloor). A blob whose head is
// older than the floor is refused whole and its modules use their built-in versions with reason "rollback"; a package
// the head does not list falls back. This stops stale and replayed items and withdrawn versions, not someone who can
// rewrite the keychain item and picks another version the current head lists.
//
// # Bounds (never weaker than built-in)
//
//   - shaper: model.json loads in core/shaping (format, dimensions, finite weights within ±1000); on a fixed
//     synthetic trace every size lies within [minWire, maxWire] and a second run with the same seed repeats it.
//   - domain-risk: model.bin decodes strictly (dga.Load) and the lists are well formed (clean.NewReference); the
//     required cases must pass.
//   - exemption-guard: every list is well formed and a superset of the built-in list: updates may add, never
//     remove.
//   - throttle: suspect loss 1–10 %, window 5–30 s, dwell 30–600 s, trial 10–60 s, trial gain 1.2–3.0, verdict base
//     1–30 min, verdict max 10 min–12 h (and not below the base), min packets 100–5000, shaped delay 50–500 ms.
//
// # Evaluation cases
//
// Every case has a name and an input shown to the user, required, and expect:
//
//   - shaper: trace {seed, envelopes 100–20000, limit} on a seeded synthetic trace of WireGuard-like envelopes;
//     expect "bounds", "deterministic", "finite" (no unusable network output), "overhead" (padding ≤ limit of the
//     unpadded bytes, limit in (0, 2]) or "padding" (at least limit of the envelopes with room are padded).
//   - domain-risk: input is a domain; expect "benign" (no risk flag), "flagged", or a flag ("dga", "typo",
//     "lookalike", "tracker", "dynamic"). Benign and dga cases are scored by the DGA model's confidence.
//   - exemption-guard: input is a domain; expect "denied" (never exempt), "allowed", or the hard-block code an exact
//     rule on it must get (for example "resolverHost").
//   - throttle: window {sent, lost, received, missing, srttMs, minRttMs} over 10 s; expect "clean", "suspect",
//     "loss" (suspect for loss: a new source port may follow) or "noMigrate" (not suspect for loss).
//
// The app carries built-in invariant cases for every module type (Case.Required; see the definitions): benign names
// stay benign and random-looking ones are flagged; public DoH, STUN and address-echo hosts stay denied; a clean
// path is not suspect, 3 % loss is suspect and queueing delay alone never moves to a new source port; the shaper
// stays in bounds, deterministic, finite, within 50 % overhead and actually pads. A comparison runs the union of the
// built-in cases, the candidate's and the live version's (the first definition of a name wins, so a package cannot
// weaken a built-in case), and activation requires every required case to pass on the candidate.
//
// # Loading
//
// The registry keeps the payload in use per module in memory. The consumer packages read theirs through seams set by
// the process registry (Options.Publish): shaping.UseModel, clean.UseReference, names.UseGuard and wg.UseThrottle;
// nil restores the built-in. The throttle parameters reach a tunnel through wg.Config/healthConfig when it opens;
// the neural shaper still never runs unshaped: a failed module falls back to built-in version 1, and if even that
// fails to load the connection fails as before. An active package that fails verification at load falls back to
// the built-in version and reports it (ListEntry.Notice, and ListEntry.Reason with the refusal's code).
//
// The tunnel extension has no shared container: the app exports the signed indexes and packages of the active
// modules the extension uses as one blob (Registry.Export) through the keychain, and the extension re-verifies
// everything (Registry.Import). Changing that keychain item can make the extension use only versions the owner
// signed that pass their bounds and required cases (possibly one rolled back or whose index expired, but only one the
// newest head the extension accepted lists) or fall back to built-in; it never runs unsigned data.
package modules
