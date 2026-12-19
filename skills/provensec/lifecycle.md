# Security throughout development

ProvenSec runs independently with the configured coding agent and its own local scanners. Select relevant controls based on the feature and its trust boundaries. Record requirements, test conditions and evidence in the project's existing plan or report.

| Phase | What to verify |
|---|---|
| Discovery | Identify data, identities, permissions, infrastructure, dependencies, tools and trust boundaries. Define owned targets. |
| Design | Choose applicable catalog and ASVS controls. Define authorized and forbidden behavior, including error handling and recovery. |
| Implementation | Check server-side authorization, least privilege, secret handling, input validation and unsafe defaults. |
| Differential review | Identify the exact base and change, inspect staged and unstaged files, trace affected interfaces and callers, test the defect and variants. |
| Before deployment | Verify the current artifact, access controls, configuration, manifest and lockfile, CI privileges, and relevant environmental tests. |
| Maintenance | Review changes to upstream packages and tools, known vulnerabilities and permission changes; investigate and contain incidents. |

## Supabase and database security

Inspect RLS and effective grants on exposed tables, views, storage and RPCs. Review SECURITY DEFINER functions, fixed search paths, execution grants, identity checks and tenant boundaries. For INSERT and UPDATE, inspect both visibility and write constraints. Use publishable keys in public clients and keep secret/service-role keys on the server.

In an owned test environment, use an anonymous session, two valid test accounts from different tenants and a permitted administrative role. Verify permitted and forbidden reads, writes, updates and deletes. For existing environments, read-only catalog queries and synthetic claims can establish individual negative scenarios. Use transactions with local roles and rollback; return aggregate results, never credentials or customer records. Synthetic identities do not establish positive authorization behavior for valid accounts.

## Dependency, CI and patch review

Inspect changed manifests and lockfiles, lifecycle scripts, external sources and version integrity before installation. Use isolated inspection without executing third-party code. Review privileged CI events, fork-controlled code, tokens, caches and deployments. Optional ecosystem advisory checks require the owner's request; prioritize known exploited issues when applicable.

Compare security changes to the base revision. Reproduce the original defect before the patch where feasible; rerun the scenario after the fix and check nearby variants and caller impact. Use the existing [deep audit](deep-audit.md) and [report format](report-format.md) for evidence and coverage.

## Skills and MCP

Review the exact version outside agent discovery paths. Trace declared tools, permissions, dependencies, destinations and execution behavior. An update can change the available tools or instructions; compare the version and behavior again. Test hostile instructions in isolated fixtures without live credentials. Use the [AI/MCP guide](../provensec-app/guides/ai-mcp.md) and [skill audit](../provensec-skill-audit/SKILL.md).

## Incidents

Preserve evidence without exposing tokens. Identify affected versions and access; coordinate containment, rotation and restoration with the owner. Verify the deployed artifact, alert delivery, permission boundaries and recurrence. Keep unavailable checks explicit.

References consulted: [OWASP ASVS via Secure Agent Playbook](https://github.com/OWASP/secure-agent-playbook), [Trail of Bits differential review](https://github.com/trailofbits/skills/tree/main/plugins/differential-review), [Codex Security](https://github.com/openai/codex-security), [Supabase Agent Skills](https://github.com/supabase/agent-skills), [OWASP agentic exploit reports](https://genai.owasp.org/2026/10/08/genai-and-agentic-ai-exploit-roundup-q3-2026/) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
