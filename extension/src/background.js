/**
 * SlopShield Background Service Worker (Manifest V3)
 * Executes Layer 1b (YAML Alias Reconciliation) and Layer 2 (Cross-Ecosystem
 * Registry Verification against PyPI JSON API and npm Registry).
 * Designed with clean hooks for Layer 3 (Random Forest) & Layer 4 (AST setup.py).
 */
/* global chrome, importScripts, SlopShieldYaml, SlopShieldExtractor */

importScripts('yaml-parser.js', 'extractor.js');

const CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const FETCH_TIMEOUT_MS = 8000;
const MAX_HISTORY_ITEMS = 40;
const MAX_LATENCY_SAMPLES = 200;

let aliasConfigPromise = null;
const memoryCache = new Map();

const DEFAULT_SETTINGS = {
  enabled: true,
  strictMode: false, // When true, also disables copy on Cross-Ecosystem Borrowing
  localEngineUrl: 'http://127.0.0.1:8765' // Reserved for Layer 3 & Layer 4
};

const DEFAULT_STATS = {
  blocksScanned: 0,
  packagesChecked: 0,
  verifiedPyPI: 0,
  unregisteredPhantom: 0,
  crossEcosystemBorrowing: 0,
  stdlibSkipped: 0,
  aliasReconciled: 0,
  latenciesMs: [],
  recentFindings: []
};

async function loadAliasConfig() {
  if (!aliasConfigPromise) {
    aliasConfigPromise = (async () => {
      const url = chrome.runtime.getURL('data/aliases.yaml');
      const res = await fetch(url);
      const text = await res.text();
      const parsed = SlopShieldYaml.parseSimpleYaml(text);
      return SlopShieldExtractor.buildAliasConfig(parsed);
    })();
  }
  return aliasConfigPromise;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function extractPyPIMetadata(json) {
  const info = (json && json.info) || {};
  const releases = (json && json.releases) || {};
  const releaseKeys = Object.keys(releases);

  let earliestUpload = null;
  for (const files of Object.values(releases)) {
    if (!Array.isArray(files)) continue;
    for (const f of files) {
      const ts = f.upload_time_iso_8601 || f.upload_time;
      if (!ts) continue;
      const t = Date.parse(ts);
      if (!Number.isNaN(t) && (earliestUpload === null || t < earliestUpload)) {
        earliestUpload = t;
      }
    }
  }

  const ageDays = earliestUpload !== null
    ? Math.max(0, Math.floor((Date.now() - earliestUpload) / (1000 * 60 * 60 * 24)))
    : null;

  const projectUrls = info.project_urls || {};
  const allUrls = [info.home_page, info.project_url, ...Object.values(projectUrls)].filter(Boolean);
  const githubUrl = allUrls.find((u) => /github\.com\/[^/\s]+\/[^/\s]+/i.test(String(u))) || null;

  return {
    name: info.name || null,
    version: info.version || null,
    summary: (info.summary || '').slice(0, 160),
    author: info.author || info.maintainer || null,
    license: info.license || null,
    homePage: info.home_page || null,
    githubUrl,
    releaseCount: releaseKeys.length,
    ageDays,
    pypiUrl: info.package_url || (info.name ? `https://pypi.org/project/${encodeURIComponent(info.name)}/` : null)
  };
}

async function queryPyPI(normalizedName) {
  const url = `https://pypi.org/pypi/${encodeURIComponent(normalizedName)}/json`;
  const res = await fetchWithTimeout(url, {
    method: 'GET',
    headers: { Accept: 'application/json' }
  });

  if (res.status === 200) {
    const data = await res.json();
    return { exists: true, status: 200, metadata: extractPyPIMetadata(data) };
  }
  if (res.status === 404) {
    return { exists: false, status: 404, metadata: null };
  }
  return { exists: null, status: res.status, metadata: null };
}

async function queryNpm(packageName) {
  const candidates = [packageName.toLowerCase()];
  if (packageName.includes('_')) {
    candidates.push(packageName.toLowerCase().replace(/_/g, '-'));
  }

  for (const name of [...new Set(candidates)]) {
    const url = `https://registry.npmjs.org/${encodeURIComponent(name)}`;
    const res = await fetchWithTimeout(url, {
      method: 'GET',
      // Abbreviated metadata keeps npm responses fast (~1–3 KB)
      headers: { Accept: 'application/vnd.npm.install-v1+json' }
    });
    if (res.status === 200) {
      const data = await res.json();
      const latestTag = data && data['dist-tags'] && data['dist-tags'].latest;
      const latestMeta = latestTag && data.versions && data.versions[latestTag];
      return {
        exists: true,
        status: 200,
        metadata: {
          name: data.name || name,
          version: latestTag || null,
          description: (latestMeta && latestMeta.description ? latestMeta.description : '').slice(0, 160),
          npmUrl: `https://www.npmjs.com/package/${encodeURIComponent(data.name || name)}`
        }
      };
    }
  }
  return { exists: false, status: 404, metadata: null };
}

async function verifyReconciledPackage(reconciled) {
  const started = performance.now();

  if (reconciled.isStdlib) {
    return {
      ...reconciled,
      verdict: 'STDLIB',
      riskLevel: 'safe',
      layer: 1,
      cached: false,
      latencyMs: Math.round(performance.now() - started),
      reason: 'Python standard library module (built-in, no PyPI download required).'
    };
  }

  const cacheKey = `${reconciled.normalizedPyPI}|${reconciled.npmCandidate}`;
  const cachedEntry = memoryCache.get(cacheKey);
  if (cachedEntry && Date.now() - cachedEntry.timestamp < CACHE_TTL_MS) {
    return {
      ...reconciled,
      ...cachedEntry.result,
      cached: true,
      latencyMs: Math.max(1, Math.round(performance.now() - started))
    };
  }

  try {
    // Layer 2a: Primary PyPI JSON API Check
    const pypi = await queryPyPI(reconciled.normalizedPyPI);

    if (pypi.exists === true) {
      const result = {
        verdict: 'VERIFIED_PYPI',
        riskLevel: 'safe',
        layer: 2,
        pypi: pypi.metadata,
        npm: null,
        reason: reconciled.aliasResolved
          ? `Resolved import alias "${reconciled.rawName}" → "${reconciled.canonicalName}" and verified on PyPI (HTTP 200).`
          : `Verified on PyPI (HTTP 200).`
      };
      memoryCache.set(cacheKey, { timestamp: Date.now(), result });
      return {
        ...reconciled,
        ...result,
        cached: false,
        latencyMs: Math.round(performance.now() - started)
      };
    }

    if (pypi.exists === false) {
      // Layer 2b: Secondary npm Registry Cross-Ecosystem Check
      const npm = await queryNpm(reconciled.npmCandidate || reconciled.canonicalName);

      if (npm.exists === true) {
        const result = {
          verdict: 'CROSS_ECOSYSTEM_BORROWING',
          riskLevel: 'warning',
          layer: 2,
          pypi: null,
          npm: npm.metadata,
          reason: `Not found on PyPI (HTTP 404), but exists as an npm (Node.js) package "${npm.metadata.name}". Likely LLM cross-ecosystem confusion.`
        };
        memoryCache.set(cacheKey, { timestamp: Date.now(), result });
        return {
          ...reconciled,
          ...result,
          cached: false,
          latencyMs: Math.round(performance.now() - started)
        };
      }

      const result = {
        verdict: 'UNREGISTERED_PHANTOM',
        riskLevel: 'danger',
        layer: 2,
        pypi: null,
        npm: null,
        reason: `Not found on PyPI (HTTP 404) or npm (HTTP 404). Unregistered hallucinated package name — high slopsquatting risk.`
      };
      memoryCache.set(cacheKey, { timestamp: Date.now(), result });
      return {
        ...reconciled,
        ...result,
        cached: false,
        latencyMs: Math.round(performance.now() - started)
      };
    }

    return {
      ...reconciled,
      verdict: 'CHECK_ERROR',
      riskLevel: 'unknown',
      layer: 2,
      cached: false,
      latencyMs: Math.round(performance.now() - started),
      reason: `PyPI returned unexpected HTTP ${pypi.status}.`
    };
  } catch (err) {
    return {
      ...reconciled,
      verdict: 'CHECK_ERROR',
      riskLevel: 'unknown',
      layer: 2,
      cached: false,
      latencyMs: Math.round(performance.now() - started),
      reason: `Network verification failed (${err && err.name === 'AbortError' ? 'timeout' : err.message || 'offline'}).`
    };
  }
}

async function recordStats(results, totalLatencyMs, pageHost) {
  const stored = await chrome.storage.local.get(['slopshield_stats']);
  const stats = { ...DEFAULT_STATS, ...(stored.slopshield_stats || {}) };

  stats.blocksScanned += 1;
  stats.latenciesMs = [...(stats.latenciesMs || []), totalLatencyMs].slice(-MAX_LATENCY_SAMPLES);

  const newFindings = [];
  for (const r of results) {
    stats.packagesChecked += 1;
    if (r.aliasResolved) stats.aliasReconciled += 1;

    if (r.verdict === 'VERIFIED_PYPI') {
      stats.verifiedPyPI += 1;
    } else if (r.verdict === 'UNREGISTERED_PHANTOM') {
      stats.unregisteredPhantom += 1;
      newFindings.push({
        pkg: r.canonicalName,
        raw: r.rawName,
        verdict: r.verdict,
        source: r.source,
        host: pageHost || 'local',
        latencyMs: r.latencyMs,
        time: Date.now()
      });
    } else if (r.verdict === 'CROSS_ECOSYSTEM_BORROWING') {
      stats.crossEcosystemBorrowing += 1;
      newFindings.push({
        pkg: r.canonicalName,
        raw: r.rawName,
        verdict: r.verdict,
        source: r.source,
        host: pageHost || 'local',
        latencyMs: r.latencyMs,
        time: Date.now()
      });
    } else if (r.verdict === 'STDLIB') {
      stats.stdlibSkipped += 1;
    }
  }

  if (newFindings.length > 0) {
    stats.recentFindings = [...newFindings, ...(stats.recentFindings || [])].slice(0, MAX_HISTORY_ITEMS);
  }

  await chrome.storage.local.set({ slopshield_stats: stats });
}

async function handleVerifyCandidates(message) {
  const started = performance.now();
  const aliasConfig = await loadAliasConfig();
  const rawCandidates = Array.isArray(message.candidates) ? message.candidates : [];

  // Reconcile and deduplicate by canonical PyPI name (keeping pip_install priority)
  const reconciledMap = new Map();
  for (const cand of rawCandidates) {
    const rec = SlopShieldExtractor.reconcileCandidate(cand, aliasConfig);
    const dedupKey = rec.isStdlib ? `stdlib:${rec.canonicalName}` : `pkg:${rec.normalizedPyPI}`;
    if (!reconciledMap.has(dedupKey) || rec.source === 'pip_install') {
      reconciledMap.set(dedupKey, rec);
    }
  }

  const reconciledList = Array.from(reconciledMap.values());
  const results = await Promise.all(reconciledList.map((rec) => verifyReconciledPackage(rec)));
  const totalLatencyMs = Math.round(performance.now() - started);

  if (!message.skipStats && results.length > 0) {
    recordStats(results, totalLatencyMs, message.pageHost).catch(() => {});
  }

  return {
    ok: true,
    results,
    totalLatencyMs
  };
}

async function handleManualCheck(inputText) {
  const trimmed = String(inputText || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Masukkan nama paket atau perintah pip install.' };
  }

  // Extract via Layer 1; if plain single package name, wrap as pip_install candidate
  let candidates = SlopShieldExtractor.extractCandidates(trimmed);
  if (candidates.length === 0) {
    candidates = trimmed
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((name) => ({
        rawName: name,
        source: 'pip_install',
        statement: `pip install ${name}`
      }));
  }

  return handleVerifyCandidates({ candidates, skipStats: true, pageHost: 'popup' });
}

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(['slopshield_settings', 'slopshield_stats']);
  if (!current.slopshield_settings) {
    await chrome.storage.local.set({ slopshield_settings: DEFAULT_SETTINGS });
  }
  if (!current.slopshield_stats) {
    await chrome.storage.local.set({ slopshield_stats: DEFAULT_STATS });
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || !message.type) return false;

  if (message.type === 'SLOPSHIELD_VERIFY') {
    handleVerifyCandidates(message)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: String(err && err.message || err) }));
    return true;
  }

  if (message.type === 'SLOPSHIELD_MANUAL_CHECK') {
    handleManualCheck(message.input)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: String(err && err.message || err) }));
    return true;
  }

  if (message.type === 'SLOPSHIELD_CLEAR_CACHE') {
    memoryCache.clear();
    chrome.storage.local.set({ slopshield_stats: DEFAULT_STATS }).then(() => {
      sendResponse({ ok: true });
    });
    return true;
  }

  if (message.type === 'SLOPSHIELD_GET_STATUS') {
    Promise.all([
      chrome.storage.local.get(['slopshield_settings', 'slopshield_stats']),
      loadAliasConfig()
    ]).then(([stored, cfg]) => {
      sendResponse({
        ok: true,
        settings: { ...DEFAULT_SETTINGS, ...(stored.slopshield_settings || {}) },
        stats: { ...DEFAULT_STATS, ...(stored.slopshield_stats || {}) },
        aliasCount: Object.keys(cfg.aliases).length,
        stdlibCount: cfg.stdlibSet.size,
        cacheSize: memoryCache.size
      });
    });
    return true;
  }

  return false;
});
