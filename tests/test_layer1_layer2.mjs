import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const EXT_DIR = path.join(ROOT, 'extension');

const { parseSimpleYaml } = require(path.join(EXT_DIR, 'src', 'yaml-parser.js'));
const {
  extractCandidates,
  reconcileCandidate,
  buildAliasConfig,
  normalizePyPIName
} = require(path.join(EXT_DIR, 'src', 'extractor.js'));

async function main() {
  console.log('=== 1. Manifest & Asset Integrity Check ===');
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);

  const requiredFiles = [
    manifest.background.service_worker,
    manifest.action.default_popup,
    ...Object.values(manifest.icons),
    ...manifest.content_scripts.flatMap((cs) => [...(cs.js || []), ...(cs.css || [])]),
    ...manifest.web_accessible_resources.flatMap((r) => r.resources || [])
  ];
  for (const rel of requiredFiles) {
    const full = path.join(EXT_DIR, rel);
    assert.ok(fs.existsSync(full), `Missing file referenced by manifest.json: ${rel}`);
  }
  console.log(`PASS: manifest.json valid (${requiredFiles.length} referenced assets verified).`);

  console.log('\n=== 2. Layer 1: YAML Parser & Alias Reconciliation ===');
  const yamlRaw = fs.readFileSync(path.join(EXT_DIR, 'data', 'aliases.yaml'), 'utf8');
  const parsedYaml = parseSimpleYaml(yamlRaw);
  const aliasConfig = buildAliasConfig(parsedYaml);

  assert.ok(Object.keys(aliasConfig.aliases).length >= 100, 'Expected >=100 aliases');
  assert.ok(aliasConfig.stdlibSet.size >= 150, 'Expected >=150 stdlib entries');
  assert.equal(aliasConfig.aliases.cv2, 'opencv-python');
  assert.equal(aliasConfig.aliases.bs4, 'beautifulsoup4');
  assert.equal(aliasConfig.aliases.PIL, 'Pillow');
  assert.equal(aliasConfig.aliases.sklearn, 'scikit-learn');
  assert.equal(aliasConfig.aliases.yaml, 'PyYAML');
  assert.equal(aliasConfig.aliases['google.genai'], 'google-genai');
  assert.ok(aliasConfig.stdlibSet.has('os') && aliasConfig.stdlibSet.has('ast') && aliasConfig.stdlibSet.has('pathlib'));
  console.log(`PASS: Loaded ${Object.keys(aliasConfig.aliases).length} aliases and ${aliasConfig.stdlibSet.size} stdlib modules.`);

  console.log('\n=== 3. Layer 1: Code Block Extraction Edge Cases ===');
  const sampleCode = `
    # Install dependencies
    $ python3 -m pip install --upgrade -r requirements.txt requests==2.31.0 uvicorn[standard] huggingface-cli-helper-pro
    pip3 install ./local_pkg git+https://github.com/user/repo.git fake-quantum-pkg-991

    """
    import fake_inside_docstring_should_not_match
    """
    import os, json
    import cv2 as cv
    from bs4 import BeautifulSoup
    from sklearn.ensemble import RandomForestClassifier
    from .local_helper import util
    from google.genai import Client
  `;

  const candidates = extractCandidates(sampleCode);
  const reconciled = candidates.map((c) => reconcileCandidate(c, aliasConfig));
  const summary = reconciled.map((r) => `${r.source}:${r.rawName}->${r.canonicalName}(stdlib=${r.isStdlib},alias=${r.aliasResolved})`);
  console.log('Extracted:', summary);

  assert.ok(reconciled.some((r) => r.canonicalName === 'requests' && r.source === 'pip_install'));
  assert.ok(reconciled.some((r) => r.canonicalName === 'uvicorn' && r.source === 'pip_install'));
  assert.ok(reconciled.some((r) => r.canonicalName === 'huggingface-cli-helper-pro' && r.source === 'pip_install'));
  assert.ok(reconciled.some((r) => r.canonicalName === 'fake-quantum-pkg-991' && r.source === 'pip_install'));
  assert.ok(reconciled.some((r) => r.rawName === 'cv2' && r.canonicalName === 'opencv-python' && r.aliasResolved));
  assert.ok(reconciled.some((r) => r.rawName === 'bs4' && r.canonicalName === 'beautifulsoup4' && r.aliasResolved));
  assert.ok(reconciled.some((r) => r.rawName === 'sklearn.ensemble' && r.canonicalName === 'scikit-learn' && r.aliasResolved));
  assert.ok(reconciled.some((r) => r.rawName === 'google.genai' && r.canonicalName === 'google-genai' && r.aliasResolved));
  assert.ok(reconciled.some((r) => r.rawName === 'os' && r.isStdlib));
  assert.ok(!reconciled.some((r) => r.rawName.includes('requirements.txt')));
  assert.ok(!reconciled.some((r) => r.rawName.includes('local_helper')));
  assert.ok(!reconciled.some((r) => r.rawName.includes('fake_inside_docstring')));
  console.log('PASS: All Layer 1 extraction & reconciliation assertions passed.');

  console.log('\n=== 4. Layer 2: Live PyPI + npm Cross-Ecosystem Checks ===');
  async function liveCheck(pkgName) {
    const t0 = performance.now();
    const norm = normalizePyPIName(pkgName);
    const pyRes = await fetch(`https://pypi.org/pypi/${encodeURIComponent(norm)}/json`);
    if (pyRes.status === 200) {
      const pyJson = await pyRes.json();
      return {
        pkg: pkgName,
        verdict: 'VERIFIED_PYPI',
        version: pyJson.info.version,
        latencyMs: Math.round(performance.now() - t0)
      };
    }
    const npmRes = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkgName.toLowerCase())}`, {
      headers: { Accept: 'application/vnd.npm.install-v1+json' }
    });
    if (npmRes.status === 200) {
      const npmJson = await npmRes.json();
      return {
        pkg: pkgName,
        verdict: 'CROSS_ECOSYSTEM_BORROWING',
        version: npmJson['dist-tags']?.latest || null,
        latencyMs: Math.round(performance.now() - t0)
      };
    }
    return {
      pkg: pkgName,
      verdict: 'UNREGISTERED_PHANTOM',
      version: null,
      latencyMs: Math.round(performance.now() - t0)
    };
  }

  const probes = [
    ['beautifulsoup4', 'VERIFIED_PYPI'],
    ['PyYAML', 'VERIFIED_PYPI'],
    ['opencv-python', 'VERIFIED_PYPI'],
    ['huggingface-cli-helper-pro', 'UNREGISTERED_PHANTOM'],
    ['py-fast-quantum-matrix', 'UNREGISTERED_PHANTOM'],
    ['express', 'CROSS_ECOSYSTEM_BORROWING'],
    ['react-dom', 'CROSS_ECOSYSTEM_BORROWING'],
    ['react-router-dom', 'CROSS_ECOSYSTEM_BORROWING'],
    // Note: lodash & tailwindcss actually have 0.0.1 placeholder packages on PyPI — motivating Layer 3 ML!
    ['lodash', null],
    ['tailwindcss', null]
  ];

  // Warm up DNS/TLS once, then measure representative per-package latency
  await fetch('https://pypi.org/pypi/requests/json').then((r) => r.text());

  const latencies = [];
  for (const [pkg, expected] of probes) {
    const res = await liveCheck(pkg);
    latencies.push(res.latencyMs);
    console.log(`  ${res.pkg.padEnd(28)} => ${res.verdict.padEnd(26)} (${res.version || '-'}) [${res.latencyMs} ms]`);
    if (expected) {
      assert.equal(res.verdict, expected, `Expected ${pkg} => ${expected}, got ${res.verdict}`);
    }
  }

  const sorted = [...latencies].sort((a, b) => a - b);
  const p50 = sorted[Math.floor(sorted.length * 0.5)];
  const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
  console.log(`\nLive Latency Summary: p50=${p50} ms, p95=${p95} ms (Target < 3000 ms)`);
  assert.ok(p50 < 3000, `p50 latency exceeded 3000 ms: ${p50}`);
  console.log('ALL LAYER 1 & LAYER 2 TESTS PASSED!');
}

main().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
