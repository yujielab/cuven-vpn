# swiftcheck: Linux stand-ins for Xcode

`ios/` builds only with Xcode on macOS (CI). For development on Linux:

    bash tools/swiftcheck/bootstrap.sh                 # once: toolchain + stub modules
    bash tools/swiftcheck/harness/check_main.sh        # typechecks app, tunnel and tests; must end with `== done` and print no error:/warning:
    bash tools/swiftcheck/xct/build.sh && tools/swiftcheck/xct/xct   # runs the pure-logic XCTests listed in build.sh

- `harness/stubs/*.swift` are minimal signature stubs of Apple frameworks (SwiftUI, NetworkExtension, CryptoKit…) and of the
  gomobile frameworks (`CuvenCore`, `CuvenEnroll`). They only prove that code typechecks; they are not the real APIs.
  When new code needs an API that has no stub, add the smallest stub, run `harness/build_mods.sh <Module>`, and say so.
- `xct/build.sh` lists the test files (`TESTS`) and sources (`SOURCES`) that compile without Apple frameworks.
- Generated files (`harness/mods`, `harness/appmod`, `xct/xct`, `xct/ck/*.a`, `xct/tests`) are not committed.
