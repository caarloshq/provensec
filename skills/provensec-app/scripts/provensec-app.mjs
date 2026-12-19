#!/usr/bin/env node
// ProvenSec app scan: secrets, code patterns and (optionally) dependencies.
// Zero dependencies: only Node and git. Nothing is installed, nothing leaves the machine.
// The trade-off is precision: this is text pattern matching, line by line, not a parser.
// The report says so: every hit is a CANDIDATE, not a finding.
//
// The rule that governs everything here: a stage that did not run NEVER shows as green.
// Silence from a tool that did not run looks exactly like silence from a clean project.

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync, statSync, lstatSync } from 'node:fs'
import { join, relative, extname, basename } from 'node:path'
import { SECRETS, CODE, looksSecret } from './rules.mjs'

const ARGS = process.argv.slice(2)
const flag = (n) => ARGS.includes(`--${n}`)
const option = (n, d) => { const i = ARGS.indexOf(`--${n}`); return i >= 0 && ARGS[i+1] ? ARGS[i+1] : d }
const DIR = option('dir', process.cwd())
const JSON_OUT = flag('json')
const FULL = flag('full-history')
const MAX_COMMITS = Number(option('commits', '400'))
const DEPENDENCIES = flag('dependencies')

const C = process.stdout.isTTY && !JSON_OUT
  ? { r:'\x1b[31m', a:'\x1b[33m', v:'\x1b[32m', c:'\x1b[36m', d:'\x1b[2m', n:'\x1b[0m', b:'\x1b[1m' }
  : { r:'', a:'', v:'', c:'', d:'', n:'', b:'' }

function run(cmd, args, opts = {}) {
  try { return { ok: true, saida: execFileSync(cmd, args, { cwd: DIR, stdio: 'pipe', timeout: opts.timeout ?? 600000, maxBuffer: 512*1024*1024 }).toString() } }
  catch (e) { return { ok: false, saida: (e.stdout?.toString() ?? '') + (e.stderr?.toString() ?? ''), codigo: e.status } }
}
/** Only the hint, never the value. `len 46 · …a1b2` */
const hint = (s) => !s ? 'no value' : (s.length <= 6 ? `len ${s.length}` : `len ${s.length} · …${s.slice(-4)}`)

const SKIP_DIRS = new Set(['node_modules', '.git', '.next', 'dist', 'build', '.venv', 'venv', '__pycache__', '.turbo', '.vercel', 'coverage', '.svelte-kit', '.nuxt', '.output'])
const CODE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro'])
const MAX_BYTES = Number(option('max-file-mb', '1')) * 1024 * 1024

// ---------------------------------------------------------------------- recon
function recon() {
  const p = {
    dir: DIR,
    git: !run('git', ['rev-parse', '--is-inside-work-tree']).ok ? false : true,
    npm: existsSync(join(DIR, 'package.json')),
    lock: existsSync(join(DIR, 'package-lock.json')),
    commits: 0, files: [], index: [], gaps: [],
  }
  if (p.git) {
    const shallow = run('git', ['rev-parse', '--is-shallow-repository'])
    if (!shallow.ok || shallow.saida.trim() !== 'false') p.gaps.push('Shallow or unverifiable Git history')
    // `-- .` limits history to the requested folder: running in a subfolder of a
    // big repo scans that folder's history, not the whole repository's.
    const r = run('git', ['rev-list', '--count', '--all', '--full-history', '--', '.'])
    p.commits = r.ok ? Number(r.saida.trim()) : 0
    if (!r.ok) p.gaps.push('git rev-list failed')
    const f = run('git', ['ls-files', '-z', '-co', '--exclude-standard'])
    if (!f.ok) p.gaps.push('git ls-files failed')
    p.files = f.ok ? [...new Set(f.saida.split('\0').filter(Boolean))] : []
    const staged = run('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z', '--relative', '--', '.'])
    if (!staged.ok) p.gaps.push('Git index not verified')
    else p.index = staged.saida.split('\0').filter(Boolean)
    const deleted = run('git', ['ls-files', '-z', '--deleted'])
    if (!deleted.ok) p.gaps.push('git ls-files --deleted failed')
    else {
      const absent = new Set(deleted.saida.split('\0').filter(Boolean))
      p.files = p.files.filter(rel => !absent.has(rel))
    }
  } else {
    p.files = walk(DIR, [], p.gaps)
  }
  return p
}
function walk(dir, list, gaps) {
  let names
  try { names = readdirSync(dir) } catch { gaps.push(relative(DIR, dir) + ": directory unreadable"); return list }
  for (const name of names) {
    if (SKIP_DIRS.has(name)) continue
    const p = join(dir, name)
    if (lstatSync(p).isSymbolicLink()) { gaps.push(relative(DIR, p) + ': symlink'); continue }
    if (statSync(p).isDirectory()) walk(p, list, gaps)
    else list.push(relative(DIR, p))
  }
  return list
}
function expectedText(rel) {
  return CODE_EXT.has(extname(rel).toLowerCase()) || /\.(?:json|ya?ml|sql|sh|env|md|txt)$/i.test(rel)
}
function validateText(text, rel, gaps) {
  if (text.includes('\u0000') || text.includes('\uFFFD')) {
    if (expectedText(rel)) gaps.push(rel + ': invalid text')
    return null
  }
  return text
}
function readText(rel, gaps) {
  const p = join(DIR, rel)
  try {
    const st = lstatSync(p)
    if (!st.isFile() || st.size > MAX_BYTES) {
      gaps.push(rel + ': non-regular file or over size limit')
      return null
    }
    return validateText(readFileSync(p, 'utf-8'), rel, gaps)
  } catch { gaps.push(rel + ': read failed'); return null }
}
function readIndex(rel, gaps) {
  const blob = run('git', ['show', ':./' + rel])
  if (!blob.ok || Buffer.byteLength(blob.saida) > MAX_BYTES) {
    gaps.push(rel + ': index content unavailable or over size limit')
    return null
  }
  return validateText(blob.saida, rel, gaps)
}
function* sources(p, gaps, filter) {
  for (const rel of p.files.filter(filter)) {
    const text = readText(rel, gaps)
    if (text !== null) yield { rel, text, origin: 'working tree' }
  }
  for (const rel of p.index.filter(filter)) {
    const text = readIndex(rel, gaps)
    if (text !== null) yield { rel, text, origin: 'Git index' }
  }
}
const inSkippedDir = (rel) => rel.split('/').some(s => SKIP_DIRS.has(s))

function matchSecrets(line, where, extra = {}) {
  const findings = []
  for (const r of SECRETS) {
    r.re.lastIndex = 0
    let m
    while ((m = r.re.exec(line))) {
      const found = m[r.group ?? 0]
      if (!looksSecret(found, r)) continue
      findings.push({ severity: r.severity, rule: r.id, says: r.says, where, hint: hint(found), ...extra })
      if (!r.re.global) break
    }
  }
  return findings
}

// ------------------------------------------------------------------ secrets stage
function secretsStage(p) {
  const e = { name: 'Secrets on disk and in history', covers: 'A02, A05', findings: [], gaps: [...p.gaps] }

  // 1. What is on disk now, tracked or not (except what .gitignore hides).
  let read = 0
  for (const rel of p.files) {
    if (inSkippedDir(rel)) continue
    const name = basename(rel)
    if (p.git && /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name)) {
      const tracked = run('git', ['ls-files', '--error-unmatch', rel]).ok
      if (tracked) e.findings.push({ severity: 'high', rule: 'env-file-tracked', says: 'Environment file tracked by git: .gitignore does not undo what was already committed', where: rel })
    }
    const t = readText(rel, e.gaps)
    if (t === null) continue
    read++
    t.split('\n').forEach((l, i) => e.findings.push(...matchSecrets(l, `${rel}:${i + 1}`)))
  }

  // 2. History. What left the disk is still in git, and that is where leaks live.
  if (!p.git) {
    return { ...e, status: 'partial', scope: `${read} files on disk`, reason: 'the folder is not a git repository: history was NOT scanned' }
  }
  for (const rel of p.index) {
    if (inSkippedDir(rel)) continue
    const name = basename(rel)
    if (/^\.env(?:\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name) && !e.findings.some(f => f.rule === 'env-file-tracked' && f.where === rel)) {
      e.findings.push({ severity: 'high', rule: 'env-file-tracked', says: 'Sensitive environment file staged in Git', where: rel, origin: 'Git index' })
    }
    const text = readIndex(rel, e.gaps)
    if (text === null) continue
    text.split('\n').forEach((line, i) => e.findings.push(...matchSecrets(line, rel + ':' + (i + 1), { origin: 'Git index' })))
  }
  if (p.commits === 0) {
    return { ...e, status: e.gaps.length ? 'partial' : 'ran', scope: `${read} files on disk · no commits yet`, reason: e.gaps.length ? 'Coverage incomplete' : undefined }
  }
  const capped = !FULL && p.commits > MAX_COMMITS
  // --relative: paths relative to the requested folder, same as the disk scan.
  const args = ['log', '--all', '--full-history', '-m', '-p', '-U0', '--relative', '--no-color', '--no-ext-diff', '--no-textconv', '--format=@@commit %H']
  if (capped) args.push(`-n`, String(MAX_COMMITS))
  args.push('--', '.')
  const r = run('git', args, { timeout: 900000 })
  if (!r.ok) {
    return { ...e, status: 'failed', reason: 'git log failed; history not verified (raw output omitted)' }
  }
  let commit = '', file = '', newLine = 0
  const seen = new Set(e.findings.map(a => `${a.rule}|${a.hint}`))
  for (const l of r.saida.split('\n')) {
    if (l.startsWith('@@commit ')) { commit = l.slice(9, 17); continue }
    if (l.startsWith('+++ ')) { file = l.slice(4).replace(/^b\//, ''); continue }
    if (l.startsWith('@@ ')) { const m = l.match(/\+(\d+)/); newLine = m ? Number(m[1]) : 0; continue }
    if (!l.startsWith('+') || l.startsWith('+++')) continue
    if (inSkippedDir(file)) { newLine++; continue }
    for (const a of matchSecrets(l.slice(1), `${file}:${newLine}`, { commit })) {
      // The same value on disk and in history is one candidate, not two.
      const k = `${a.rule}|${a.hint}`
      if (seen.has(k)) continue
      seen.add(k)
      e.findings.push({ ...a, says: `${a.says}. It is in git history: rotate it, deleting the file is not enough` })
    }
    newLine++
  }
  const scope = `${read} files on disk · ${capped ? `${MAX_COMMITS} of ${p.commits}` : p.commits} commits`
  return { ...e, status: e.gaps.length ? 'partial' : 'ran', scope, partial: capped, reason: e.gaps.length ? 'Coverage incomplete' : undefined }
}

// ---------------------------------------------------------------------- code stage
function codeStage(p) {
  const e = { name: 'Dangerous and insecure code', covers: 'A02, A05, A11, A12, A14, A24, A27, A29, A38', findings: [], gaps: [...p.gaps] }
  let read = 0
  const filter = rel => !inSkippedDir(rel) && (CODE_EXT.has(extname(rel).toLowerCase()) || /next\.config\./.test(rel)) && !/\.min\.(js|mjs)$/.test(rel)
  for (const { rel, text: t, origin } of sources(p, e.gaps, filter)) {
    read++
    const isClient = /^\s*['"]use client['"]/m.test(t)
    t.split('\n').forEach((l, i) => {
      const s = l.trim()
      if (s.startsWith('//') || s.startsWith('*') || s.startsWith('/*')) return
      for (const r of CODE) {
        if (r.clientOnly && !isClient) continue
        if (!r.re.test(l)) continue
        if (r.except && r.except.test(l)) continue
        e.findings.push({ severity: r.severity, rule: r.id, says: r.says, where: `${rel}:${i + 1}`, origin })
      }
    })
    const fallback = CODE.find(r => r.id === 'secret-with-fallback')
    for (const match of t.matchAll(new RegExp(fallback.re.source, 'g'))) {
      if (!match[0].includes('\n')) continue
      const line = t.slice(0, match.index).split('\n').length
      e.findings.push({ severity: fallback.severity, rule: fallback.id, says: fallback.says, where: rel + ':' + line, origin })
    }
  }
  if (e.gaps.length) return { ...e, status: 'partial', reason: 'Code files not verified', scope: String(read) + ' files' }
  if (read === 0) return { ...e, status: 'ran', scope: 'no JavaScript or TypeScript files found' }
  return { ...e, status: 'ran', scope: `${read} code files · text pattern matching, not parsing` }
}

// Configuration checks are candidates; they do not prove effective database or CI permissions.
const CONFIG_RULES = [
  { id: 'rls-disabled', severity: 'high', says: 'Migration disables RLS; verify final exposure', re: /\balter\s+table\b[^;]*\bdisable\s+row\s+level\s+security\b/gi, file: /\.sql$/i },
  { id: 'security-definer', severity: 'warning', says: 'Check function search_path, grants and authorization', re: /\bsecurity\s+definer\b/gi, file: /\.sql$/i },
  { id: 'ci-privileged-event', severity: 'warning', says: 'Review execution of fork contributions on pull_request_target', re: /\bpull_request_target\b/g, file: /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/ },
  { id: 'ci-token-write-all', severity: 'high', says: 'Workflow token has all write permissions; restrict scope', re: /(?:^|\n)\s*['"]?permissions['"]?\s*:\s*['"]?write-all\b/g, file: /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/ },
]
function configurationStage(p) {
  const e = { name: 'Database and CI configuration', covers: 'A01, A47', findings: [], gaps: [...p.gaps] }
  let read = 0
  const filter = rel => !inSkippedDir(rel) && CONFIG_RULES.some(r => r.file.test(rel))
  for (const { rel, text, origin } of sources(p, e.gaps, filter)) {
    read++
    for (const rule of CONFIG_RULES.filter(r => r.file.test(rel))) {
      for (const match of text.matchAll(rule.re)) {
        const line = text.slice(0, match.index).split('\n').length
        e.findings.push({ severity: rule.severity, rule: rule.id, says: rule.says, where: rel + ':' + line, origin })
      }
    }
  }
  return { ...e, status: e.gaps.length ? 'partial' : 'ran', scope: String(read) + ' SQL and workflow files', reason: e.gaps.length ? 'Coverage incomplete' : undefined }
}
function supplyChainStage(p) {
  const e = { name: 'Local supply chain', covers: 'A44', findings: [], gaps: [...p.gaps] }
  let read = 0
  const filter = rel => !inSkippedDir(rel) && basename(rel) === 'package.json'
  for (const { rel, text, origin } of sources(p, e.gaps, filter)) {
    try {
      const manifest = JSON.parse(text)
      read++
      for (const name of ['preinstall', 'install', 'postinstall', 'prepare']) {
        if (manifest.scripts?.[name]) e.findings.push({ severity: 'warning', rule: 'install-script', says: 'Inspect lifecycle script ' + name, where: rel, origin })
      }
      for (const deps of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
        for (const [name, version] of Object.entries(deps || {})) {
          if (/^(?:https?:|git\+|github:|gitlab:|bitbucket:|file:)/i.test(String(version))) e.findings.push({ severity: 'warning', rule: 'special-dependency-source', says: 'Verify origin and immutable revision of ' + name, where: rel, origin })
        }
      }
    } catch { e.gaps.push(rel + ': invalid manifest') }
  }
  return { ...e, status: e.gaps.length ? 'partial' : 'ran', scope: String(read) + ' npm manifests', reason: e.gaps.length ? 'Coverage incomplete' : undefined }
}

// ---------------------------------------------------------------- deps stage
function depsStage(p) {
  const e = { name: 'Vulnerable dependencies', covers: 'A28', findings: [] }
  if (!DEPENDENCIES) return { ...e, status: 'not-requested', reason: 'not requested. It sends your package list and versions to the npm registry', fix: 'run with --dependencies' }
  if (!p.npm) return { ...e, status: 'did-not-run', reason: 'no package.json: no ecosystem to audit' }
  if (!p.lock) return { ...e, status: 'did-not-run', reason: 'package.json without package-lock.json: without a lockfile the audit cannot know installed versions' }

  const r = run('npm', ['audit', '--json'], { timeout: 300000 })
  let d = {}
  try { d = JSON.parse(r.saida) } catch { return { ...e, status: 'failed', reason: 'npm audit returned unreadable JSON (offline?)' } }
  if (!d || typeof d !== 'object' || (!d.error && (!d.vulnerabilities || !d.metadata?.vulnerabilities))) return { ...e, status: 'failed', reason: 'npm audit returned incomplete data' }
  if (d.error) return { ...e, status: 'failed', reason: `npm audit: ${String(d.error.summary || d.error.code || 'erro').slice(0, 120)}` }
  const vs = d.vulnerabilities || {}
  const map = { critical: 'critical', high: 'high', moderate: 'warning', low: 'info', info: 'info' }
  e.findings = Object.entries(vs).map(([name, v]) => ({
    severity: map[v.severity] || 'warning',
    rule: 'vulnerable-dependency',
    where: name,
    // npm audit does not know reachability. Direct vs transitive is the honest proxy.
    reach: v.isDirect ? 'direct dependency' : 'transitive, your code may never call it',
  }))
  const m = d.metadata?.vulnerabilities || {}
  return { ...e, status: 'ran', scope: `${d.metadata?.dependencies?.total ?? '?'} packages`,
           summary: `${m.critical||0} critical · ${m.high||0} high · ${m.moderate||0} moderate · ${m.low||0} low` }
}

// ---------------------------------------------------------------------- output
const ORDER = { critical: 0, high: 1, warning: 2, info: 3 }
const LABEL = { critical: `${C.r}CRITICAL${C.n}`, high: `${C.r}HIGH${C.n}`, warning: `${C.a}WARNING${C.n}`, info: `${C.d}INFO${C.n}` }

function report(p, stages) {
  const map = new Map()
  for (const e of stages) for (const a of (e.findings || [])) {
    const k = `${a.rule}|${a.where}|${a.origin || ''}`
    if (map.has(k)) map.get(k).times++
    else map.set(k, { ...a, stage: e.name, times: 1 })
  }
  const all = [...map.values()]
  all.sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.where.localeCompare(b.where))
  const count = (g) => all.filter(a => a.severity === g).length
  const gaps = stages.filter(e => e.partial || !['ran', 'not-requested'].includes(e.status))

  if (JSON_OUT) {
    console.log(JSON.stringify({ project: { ...p, files: p.files.length, index: p.index.length }, stages, findings: all }, null, 2))
  } else {
    console.log(`${C.b}provensec · app scan${C.n}  ${C.d}${p.dir}${C.n}`)
    console.log(`${C.d}${p.commits} commits · ${p.files.length} files · Node and git only, nothing leaves this machine${DEPENDENCIES ? ' (except the npm audit you asked for)' : ''}${C.n}\n`)

    console.log(`${C.b}Coverage${C.n}`)
    for (const e of stages) {
      const mark = e.status === 'ran' && !e.partial ? `${C.v}✔${C.n}` : e.status === 'not-requested' ? `${C.d}–${C.n}` : `${C.r}❌${C.n}`
      const tail = e.status === 'ran'
        ? `${C.d}${e.scope}${e.partial ? ' · PARCIAL' : ''}${C.n}`
        : `${e.status === 'not-requested' ? C.d : C.r}${e.scope ? e.scope + ' · ' : ''}${e.reason}${C.n}${e.fix ? `  ${C.c}→ ${e.fix}${C.n}` : ''}`
      for (const gap of e.gaps || []) console.log('  ✗ ' + gap)
      console.log(`  ${mark} ${e.name.padEnd(34)} ${tail}`)
    }

    if (all.length) {
      console.log(`\n${C.b}Candidates${C.n} ${C.d}(each goes through verdict.md before it becomes a finding)${C.n}`)
      for (const a of all.slice(0, 60)) {
        console.log(`  ${LABEL[a.severity]}  ${a.says || a.rule}${a.times > 1 ? ` ${C.d}×${a.times}${C.n}` : ''}`)
        console.log(`        ${C.d}${a.where}${a.origin ? ' · ' + a.origin : ''}${a.commit ? ` · commit ${a.commit}` : ''}${a.hint ? ` · ${a.hint}` : ''}${C.n}`)
        if (a.reach) console.log(`        ${a.reach}`)
      }
      if (all.length > 60) console.log(`  ${C.d}… and ${all.length - 60} more${C.n}`)
    }

    console.log(`\n${C.b}Verdict${C.n}`)
    console.log(`  ${count('critical')} critical · ${count('high')} high · ${count('warning')} warning · ${count('info')} info`)
    if (gaps.length) console.log(`  ${C.r}${gaps.length} stage(s) did not fully run. This is NOT a green.${C.n}`)
    if (stages.some(e => e.partial)) console.log(`  ${C.a}History scanned in part. Run with --full-history for the rest.${C.n}`)
    if (!all.length && !gaps.length) console.log(`  ${C.d}No candidates is not proof of absence: it is absence of matched patterns.${C.n}`)
  }
  const blocks = count('critical') + count('high') > 0
  return blocks ? 2 : (gaps.length ? 1 : 0)
}

// --------------------------------------------------------------------------- main
if (flag('help') || flag('h')) {
  console.log(`provensec app scan: secrets, code patterns, dependencies

usage: provensec-app [--dir <folder>] [--full-history] [--commits N]
                     [--max-file-mb N] [--dependencies] [--json]

  Looks for keys and passwords on disk and in git history, and for dangerous
  code patterns. Node and git only: nothing installed, nothing leaves the machine.
  --dependencies runs npm audit, which contacts the npm registry.

  Exit 0 = everything ran, nothing critical/high
  Exit 1 = some stage did not fully run (declared gap, NOT a green)
  Exit 2 = critical or high candidates found`)
  process.exit(0)
}
if (!Number.isInteger(MAX_COMMITS) || MAX_COMMITS < 1 || !Number.isFinite(MAX_BYTES) || MAX_BYTES <= 0) { console.error('Invalid scan limits'); process.exit(1) }
const p = recon()
const stages = [secretsStage(p), codeStage(p), configurationStage(p), supplyChainStage(p), depsStage(p)]
process.exit(report(p, stages))
