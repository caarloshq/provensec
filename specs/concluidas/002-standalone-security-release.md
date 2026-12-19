# ProvenSec 1.1.0 — standalone security release

Approved scope: port the applicable security improvements into the standalone public checkout, preserve existing evidence-led audits and public packaging, prepare a release draft. Publication authorized on December 19, 2026.

| Area | Acceptance |
|---|---|
| Application scanner | Current Supabase secrets, staged content, multiline defaults, coverage gaps, SQL/CI and package manifest checks; preserve JSON/CLI contract. |
| Third-party skills and MCP | Detect lifecycle scripts, executable process patterns and missing dependency coverage; avoid printing suspicious source text. |
| Standalone workflow | Lifecycle/differential review, current reference attribution, implicit skill discovery and optional native context routing in Codex; keep VPS external. |
| Verification | Existing public gate, added fixtures, report validation, standalone installation path and review. |

## Evidence

- 72 rule cases and 35 report/history/release regression tests passed (107 tests).
- Independent review reproduced staged environment-file and merge-only secret gaps; both were fixed and added to regressions. Public gate re-run on the final tree.
- Optional Codex hook is limited to context routing from the standalone package. No engineering skill dependency or server engine bundled.
- English release notes in releases/v1.1.0.md.

- Portable copy: app scanner returned 2 on a synthetic disabled-RLS migration, skill scanner returned 2 for a synthetic postinstall, and the Codex route resolved only the three ProvenSec skill paths in a temporary standalone tree.
- Claude plugin validator passed and listed all three skills. Existing catalog-listing icon and marketplace install-line advice remain optional validator warnings.
