# The app branch: the iOS app's redesign

The owner's brief (SGT 12/9). Read it before changing anything under ios/.

## What the app must be

- For everyone. A person who has never used a VPN app sets it up and uses it without help.
- Simple and well made. Fewer pages, fewer buttons, fewer settings to touch by hand. What most people never change is folded
  away, not shown on the first screens.
- The current visual style stays: colors, type, components, icons. The layout changes.
- Every word a customer reads is short and plain: no protocol names where a plain word works, no jargon, no long explanations
  on the main screens. Details go behind a single "?" or a folded section.

## What changes

- Remove features most people don't need, the speed test first.
- Rebuild the monitoring page. It jitters today and isn't useful. It shows a few stable numbers a customer cares about, without
  layout shifts or constant animation.
- Merge the three on-device neural networks into one model, **Cuven Sulfur**, that keeps each one's function and each one's
  safety limits and tests.
- Rome and Solomon are still being improved on their branches. Protocol-specific screens and defaults get targeted
  adjustments once they are ready; until then, keep each protocol's behaviour as it is.

## How work lands

- Branches merge into `app`. A push to `app` runs CI, the iOS build and tests included; that is the only place Swift compiles.
- `app` merges into `main` when its CI is green, then `main` into `rome` and `solomon`, as for the protocol branches.
- Core changes (Cuven Sulfur, removing the speed test's plumbing) follow the shared-code rules in CLAUDE.md.
