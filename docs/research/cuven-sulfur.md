# Cuven Sulfur

Session app-sulfur2, SGT 2026-12-09. The owner's ask: 「3个神经网络3合1，新的神经网络名为Cuven Sulfur集成原来3个神经网络的功能」.

## What Sulfur is

Cuven Sulfur is one signed module, `sulfur` (kind model, site both, core/modules/kind_sulfur.go): one package, one
version, one card in the app and one update flow. Inside it are **heads**. Each head keeps its own form, function,
inputs, site, cap, bounds and cases; Sulfur only packs them together and updates them as one.

It is honest to say what the heads are. **None of them is a neural network today.** The app never calls Sulfur or any
head a neural network.

| Head | Job in the app | What it is | Site | Cap | Files (required; optional) | Supersedes |
|---|---|---|---|---|---|---|
| names | 识别可疑域名 | an integer logistic regression over 10 label features (dga.Load) and five reference lists (clean.NewReference) | app | 512 KiB | names-model.bin, names-confusables.txt, names-dynamic.txt, names-system.txt, names-trackers.txt, names-wellknown.txt | domain-risk |
| throttle | 发现限速 | thresholds that act (wg.ThrottleParams); an optional tinynn 20-12-1 classifier that runs in shadow only | ext | 32 KiB | throttle-params.json; throttle-rule.json, throttle-plan.json, throttle.cvnn | throttle |

- **names.** The tinynn candidate for this head failed rule R (LEDGER-2026-12-W1:375), so there is no network here.
  `names.cvnn` is reserved: a package that carries it is refused. The training evaluation sits in model.bin's Meta and
  is gated at load and in tests: held-out benign false-positive rate at most 0.01 and synthetic-DGA recall at least
  0.90 (the built-in model: 0.0071 and 0.9124). Its 7 built-in cases run in the app (site "app").
- **throttle.** The thresholds decide. throttle.cvnn, when present, is tinynn's SiteThrottle classifier: proven at load
  (canonical encoding, caps, monotone suspect score, interval bounds, self-tests) and re-proven on the device, and it
  only shadows the rule. Its 3 window cases run in the app and in the extension.

## Why there is no shaping head

The plan had a third head, shaping (the shaper's channel tables, 56 KiB). The Solomon defaults session removed
报文大小整形: on `app` the tunnel passes `shaping: 0` for every profile and the profile field is gone, so no shipped
app reads the channel tables. core/mobile still accepts shaping 1 for tests, fieldlab and the tell arms, which use the
built-in tables, not a module. A head nothing consumes would add bytes, checks and a claim the app cannot back, so
Sulfur ships two heads. The `shaper` module stays registered and unchanged; if shaping returns, it comes back as a
third head with its own cap (56 KiB), its proof ("post-processing of the default draw", re-run with channel.Parse)
and its 5 trace cases, and the MLP stays retired.

## Cases

A case goes to a head by its input: a `window` to throttle, a bare domain to names (it must say site "app"). A `trace`
is refused (no shaping head). The built-in cases are domain-risk's 7 and throttle's 3, unchanged; a package's own cases
join them and cannot weaken a built-in one (the first definition of a name wins).

## Caps and the extension

- Package.check applies each head's cap to that head's own files. The registry slot (order 15, both, cap 32 KiB)
  covers the extension heads only.
- The extension checks the signature and hash of the whole package, decodes only the throttle head, re-runs only its
  proof, and never decodes the names bytes. The names bytes still travel to the extension, because the hash covers
  them, so the transfer limit for Sulfur is every head's cap (544 KiB); the inflated count against the extension's
  4 MiB total covers only the extension heads.
- Tests: TestSulfurHeadCaps, TestSulfurExtensionNeverDecodesNames (a signed package whose names model the app refuses
  is admitted by the extension, its names never parsed; altered names bytes still fail the hash).

## Migration

- shaper, domain-risk and throttle stay registered and unchanged; their ModulesList rows are byte for byte the same
  (mobile TestModulesListUnchanged). Old apps skip "sulfur" in the index (unknown ids are ignored).
- Built-in Sulfur v1 has no payload: it names the domain-risk and throttle versions in use, and evaluation compares a
  candidate against them.
- Activating Sulfur v2 or later makes its heads supersede domain-risk and throttle. Their rows get `supersededBy:
  "sulfur"`; Sulfur's row lists `heads` (what runs for each now) and `supersedes`.
- 撤销 or a fallback re-applies the legacy modules exactly as they were (TestSulfurSupersedesAndRollsBack,
  TestSulfurFallbackRestoresLegacy).

## Privacy

Sulfur adds no network contact and no data flow. Checking happens exactly as today: only when the person taps
检查更新, the app fetches the signed index and packages from the module source, in ModulesService (ModuleServices.swift,
the one file scripts/privacy-gate.sh allows URLSession in). Evaluation runs on the device. No domain, address or traffic
data leaves it; the registry stores only module ids, versions, hashes and times.

## Tools

`core/cmd/cuven-sulfur` packs, inspects and verifies. Training stays in the heads' own trainers (cuven-exempt-train,
cuven-throttle-train); signing and the index stay in cuven-module.

    go run ./cmd/cuven-sulfur pack -version 2 -notes "…" -names DIR -throttle DIR [-cases FILE] -out ../modules/packages/sulfur-2.json
    go run ./cmd/cuven-sulfur inspect -package ../modules/packages/sulfur-2.json
    go run ./cmd/cuven-sulfur verify -package ../modules/packages/sulfur-2.json

CI gate: TestSulfurBuiltinsPack packs the built-in heads with pathclass/testdata/u3-candidate.cvnn and validates the
package (caps, proof re-run, every head loaded, every required case), and checks the names evaluation gate.
