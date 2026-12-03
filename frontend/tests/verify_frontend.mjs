import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const srcDir = path.resolve(import.meta.dirname, '..', 'src')

function walkFiles(dir) {
  const out = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkFiles(full))
    else if (/\.(js|jsx)$/.test(entry.name)) out.push(full)
  }
  return out
}

test('All App.jsx lazy page imports resolve to existing files', () => {
  const appSrc = fs.readFileSync(path.join(srcDir, 'App.jsx'), 'utf8')
  const imports = [...appSrc.matchAll(/import\(['"](\.\/pages\/[^'"]+)['"]\)/g)].map((m) => m[1])
  assert.ok(imports.length >= 18, `Expected >= 18 lazy page routes, got ${imports.length}`)
  for (const rel of imports) {
    const filePath = path.join(srcDir, `${rel}.jsx`)
    assert.ok(fs.existsSync(filePath), `Missing page file: ${filePath}`)
  }
})

test('All SocLayout.jsx navigation routes exist in App.jsx', () => {
  const appSrc = fs.readFileSync(path.join(srcDir, 'App.jsx'), 'utf8')
  const layoutSrc = fs.readFileSync(path.join(srcDir, 'layouts', 'SocLayout.jsx'), 'utf8')
  const navPaths = [...layoutSrc.matchAll(/to:\s*['"]\/([^'"]*)['"]/g)].map((m) => m[1])
  assert.ok(navPaths.length >= 15, `Expected >= 15 nav links, got ${navPaths.length}`)
  for (const p of navPaths) {
    if (p === '') {
      assert.match(appSrc, /<Route\s+index\s+element=/)
    } else {
      assert.ok(appSrc.includes(`path="${p}"`), `Route path "${p}" missing from App.jsx`)
    }
  }
})

test('No hardcoded backend secrets or external API keys in frontend source', () => {
  const files = walkFiles(srcDir)
  for (const f of files) {
    const content = fs.readFileSync(f, 'utf8')
    assert.ok(!/AIza[0-9A-Za-z_-]{20,}/.test(content), `Potential Google API key found in ${f}`)
    assert.ok(!/GEMINI_API_KEY|VIRUSTOTAL_API_KEY|ABUSEIPDB_API_KEY/.test(content), `Backend secret env name referenced in ${f}`)
  }
})
