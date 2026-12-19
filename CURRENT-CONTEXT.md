# Current context — ProvenSec

Updated: 2026-12-19

## State

Standalone 1.1.0 published on December 19, 2026 as [v1.1.0](https://github.com/caarloshq/provensec/releases/tag/v1.1.0), commit a9e6fe8: staged content, coverage gaps, modern Supabase secrets, configuration and supply-chain checks, third-party skill inspection, lifecycle guide, optional Codex routing and new regression tests. The VPS package remains external. [Release notes](releases/v1.1.0.md) and [release specification](specs/concluidas/002-standalone-security-release.md).

Implementation and local presentation committed in `507663b` on `main`. Evidence-led reviews include a report validator, bounded coverage, independent deep verification, stable finding identities and AI/MCP guidance. Quick scans remain available. README is a concise designer-oriented introduction with source attribution.

## Verification

The 1.1.0 update passed 72 rule cases and 35 report/history/release tests. Independent review found and corrected staged environment and merge-only history gaps.

23 report/history tests and 70 rule cases passed. Public checks passed for secrets, private references and links. Review fixed partial-history success, CLI symlink entry detection and inconsistent sandbox requirements for source-only review. Evidence: [completed specification](specs/concluidas/001-evidence-led-audits.md).

## Decisions

Cloudflare contributed methodology; its scripts were not installed or copied. Report validation proves structural consistency, not security. Deep review is agent-coordinated, with runtime execution blocked when required sandbox controls are unavailable. The README explains curation rather than claiming measured optimization.

## Next step

The public release is confirmed. Future changes should retain independent installation, run the public gate and verify the exact remote and revision before publication.

## Limits

No real deployed target was audited and no sandbox implementation was built. Existing workspace-wide broken specification links are outside this project; project links passed.

## Recent session

2026-12-19: standalone security update, independent review, public gate, commit and GitHub release. The local scanner and optional Codex context hook were tested in isolated fixtures. Earlier evidence-led audit work remains in the completed specifications.
