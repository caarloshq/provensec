#!/usr/bin/env node
// Explicitly install the optional context hook. Trust it separately in Codex.
import { existsSync, readFileSync, mkdirSync, copyFileSync, writeFileSync, renameSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const home = process.env.CODEX_HOME || join(homedir(), '.codex')
const file = join(home, 'hooks.json')
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'"
const command = 'node ' + quote(fileURLToPath(new URL('./route.mjs', import.meta.url)))
try {
  const data = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { hooks: {} }
  if (!data.hooks || typeof data.hooks !== 'object' || Array.isArray(data.hooks)) throw new Error('Invalid hooks.json')
  const groups = data.hooks.UserPromptSubmit ?? []
  if (!Array.isArray(groups)) throw new Error('Invalid UserPromptSubmit groups')
  if (!groups.some(g => g.hooks?.some(h => h.command === command))) {
    data.hooks.UserPromptSubmit = [...groups, { hooks: [{ type: 'command', command, timeout: 10, statusMessage: 'ProvenSec: selecting security checks' }] }]
    mkdirSync(dirname(file), { recursive: true })
    if (existsSync(file)) copyFileSync(file, file + '.before-provensec-' + new Date().toISOString().replace(/[:.]/g, '-') + '.bak')
    const temp = file + '.provensec-' + process.pid + '.tmp'
    writeFileSync(temp, JSON.stringify(data, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
    renameSync(temp, file)
  }
  console.log('Review and trust the ProvenSec UserPromptSubmit hook in Codex /hooks.')
} catch (error) { console.error(error.message); process.exitCode = 1 }
