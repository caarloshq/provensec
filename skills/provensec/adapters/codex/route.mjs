#!/usr/bin/env node
// Optional Codex UserPromptSubmit hook. Routes context; never runs an audit or a remote action.
import { readFileSync, existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { join, dirname } from 'node:path'

const base = fileURLToPath(new URL('../../', import.meta.url))
const siblings = dirname(realpathSync(base))
const routes = [
  ['app', /\b(?:auth(?:entication|orization)?|login|oauth|jwt|session|rls|supabase|postgres|migration|tenant|secret|credentials?|api key|vulnerability|security|dependency|dependencies|lockfile|npm audit|ci\/cd|github actions|deploy|sql injection|api rest|provensec|autenticacao|autorizacao|seguranca|permissoes|banco de dados|injecao sql|pacotes npm)\b/i, join(siblings, 'provensec-app', 'SKILL.md')],
  ['skill', /\b(?:skills?|plugins?|mcp|prompt injection|agents?|agentes?|injecao de prompt)\b/i, join(siblings, 'provensec-skill-audit', 'SKILL.md')],
  ['server', /\b(?:vps|firewall|ssh|tls|infrastructure|infraestrutura|servidor|hostinger)\b/i, join(base, 'SKILL.md')],
  ['operations', /\b(?:incident|incidente|monitoring|monitoramento|observability|observabilidade|backups?|rollback)\b/i, join(base, 'availability.md')],
]

export function route(event) {
  if (event.hook_event_name !== 'UserPromptSubmit') return null
  const prompt = String(event.prompt || '').normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase()
  const selected = routes.filter(([, re]) => re.test(prompt))
  if (!selected.length) return null
  const paths = [...new Set([join(base, 'SKILL.md'), ...selected.map(([, , path]) => path)])]
  const available = paths.filter(p => existsSync(p))
  const missing = paths.filter(p => !existsSync(p))
  const context = [
    'ProvenSec: review the applicable security controls during planning and verification.',
    'Load: ' + available.join(', ') + '.',
    missing.length ? 'Unavailable routes: ' + missing.join(', ') + '. Record the gap.' : '',
    'Only run checks within the authorized scope. Server controls use the optional external VPS package; this hook only routes context.',
  ].filter(Boolean).join(' ')
  return { hookSpecificOutput: { hookEventName: 'UserPromptSubmit', additionalContext: context } }
}
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = route(JSON.parse(readFileSync(0, 'utf8')))
    if (result) console.log(JSON.stringify(result))
  } catch {
    console.log(JSON.stringify({ systemMessage: 'ProvenSec: context routing could not be evaluated.' }))
  }
}
