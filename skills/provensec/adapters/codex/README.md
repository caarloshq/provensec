# Optional Codex routing

ProvenSec's skill description and agent metadata support implicit discovery. It can also route relevant requests through Codex's native UserPromptSubmit event. The hook only adds security context; it does not run scans, change infrastructure, or call other skills outside the ProvenSec bundle.

After installing the three ProvenSec skills, locate this adapter from the installed ProvenSec folder and run:

    node adapters/codex/install.mjs

Review and trust the new hook in Codex /hooks. Existing hook entries are preserved. The installer is optional and uses Node.js only. The agent still selects checks based on actual risk and verifies authorized outcomes. If the sibling scanner skills are unavailable, the hook records that gap. Server testing and prevention continue to use the separately installed VPS package.

See [Codex hooks](https://developers.openai.com/codex/hooks) and the [ProvenSec workflow](../../lifecycle.md).
