# Owner's standing principles (apply to every design and implementation from now on)

Verbatim, 2026-12-02: 「尽可能全部使用自研方案，如果效果更好，就优先选择工程量大的方案，如果可以推向到极限或者从没有人实现或想到的方案即使工程量复杂你也去做」

1. **Build it ourselves whenever possible.**
   - Prefer in-house designs and implementations to adopting a third-party protocol, library, service, model or list as
     the solution.
   - Learn from others: protocols, papers, open-source projects. Then build our own version, fitted to Cuven, rather than
     embedding theirs.
   - Third-party code or data is acceptable only where building our own is impossible or clearly worse, for example:
     - the Go standard library;
     - the vendored quic-go fork;
     - public reference data used as *training input* rather than shipped as the product's judgement.
   - State the reason each time.
2. **Effect beats effort.** When two options differ in quality, choose the better one even if it costs much more
   engineering.
3. **Push to the limit, and do the unprecedented.** When an approach can go further than the state of the art, or
   nobody has built or thought of it, do it even if it is complex, as long as it is better.
4. **Non-negotiable even so** (ambition never overrides these):
   - **fail closed;**
   - **高安全模式 never weaker;**
   - backward compatibility: old relays, old clients and saved QR codes keep working; new behaviour is negotiated;
   - privacy:
     - on-device only;
     - no telemetry;
     - no new persistent storage of sites, addresses, keys or traffic contents;
   - the iOS Network Extension budget (about 50 MB, battery);
   - **honest claims**: something novel that is untested in the field ships as experimental and is described as such;
   - measurable: every ambitious component comes with its own test oracle or benchmark. "Better" must be shown, not
     asserted.
5. **Ambition is staged, not reckless.**
   - Big designs are split into parallel work packages with disjoint file ownership.
   - Each package lands behind negotiation, a mode or a module version, so a failed experiment never breaks the
     connection.
