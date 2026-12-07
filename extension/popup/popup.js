/* global chrome */
(function () {
  'use strict';

  const statusPill = document.getElementById('status-pill');
  const toggleEnabled = document.getElementById('toggle-enabled');
  const toggleStrict = document.getElementById('toggle-strict');
  const manualForm = document.getElementById('manual-form');
  const manualInput = document.getElementById('manual-input');
  const manualBtn = document.getElementById('manual-btn');
  const manualResult = document.getElementById('manual-result');
  const yamlMeta = document.getElementById('yaml-meta');
  const statVerified = document.getElementById('stat-verified');
  const statPhantom = document.getElementById('stat-phantom');
  const statCross = document.getElementById('stat-cross');
  const statAlias = document.getElementById('stat-alias');
  const latP50 = document.getElementById('lat-p50');
  const latP95 = document.getElementById('lat-p95');
  const cacheCount = document.getElementById('cache-count');
  const recentList = document.getElementById('recent-list');
  const clearBtn = document.getElementById('clear-btn');

  let settingsCache = { enabled: true, strictMode: false };

  function percentile(arr, p) {
    if (!arr || arr.length === 0) return null;
    const sorted = [...arr].sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
    return sorted[Math.max(0, idx)];
  }

  function renderStatus(res) {
    if (!res || !res.ok) return;
    settingsCache = res.settings;
    toggleEnabled.checked = Boolean(res.settings.enabled);
    toggleStrict.checked = Boolean(res.settings.strictMode);

    statusPill.textContent = res.settings.enabled ? 'Active' : 'Paused';
    statusPill.classList.toggle('is-paused', !res.settings.enabled);

    yamlMeta.textContent = `${res.aliasCount} aliases · ${res.stdlibCount} stdlib`;
    cacheCount.textContent = String(res.cacheSize || 0);

    const s = res.stats || {};
    statVerified.textContent = String(s.verifiedPyPI || 0);
    statPhantom.textContent = String(s.unregisteredPhantom || 0);
    statCross.textContent = String(s.crossEcosystemBorrowing || 0);
    statAlias.textContent = String(s.aliasReconciled || 0);

    const p50 = percentile(s.latenciesMs || [], 50);
    const p95 = percentile(s.latenciesMs || [], 95);
    latP50.textContent = p50 !== null ? `${p50} ms` : '—';
    latP95.textContent = p95 !== null ? `${p95} ms` : '—';

    recentList.textContent = '';
    const recent = s.recentFindings || [];
    if (recent.length === 0) {
      const li = document.createElement('li');
      li.className = 'empty-item';
      li.textContent = 'No hallucinated or cross-ecosystem packages flagged yet.';
      recentList.appendChild(li);
    } else {
      for (const item of recent.slice(0, 8)) {
        const li = document.createElement('li');
        li.className = 'recent-item';

        const pkgSpan = document.createElement('span');
        pkgSpan.className = 'recent-pkg';
        pkgSpan.textContent = item.pkg;

        const tagSpan = document.createElement('span');
        const isPhantom = item.verdict === 'UNREGISTERED_PHANTOM';
        tagSpan.className = `recent-tag ${isPhantom ? 'tag-phantom' : 'tag-cross'}`;
        tagSpan.textContent = isPhantom ? 'PHANTOM' : 'NPM BORROW';

        li.appendChild(pkgSpan);
        li.appendChild(tagSpan);
        recentList.appendChild(li);
      }
    }
  }

  function refresh() {
    chrome.runtime.sendMessage({ type: 'SLOPSHIELD_GET_STATUS' }, renderStatus);
  }

  function saveSettings(partial) {
    settingsCache = { ...settingsCache, ...partial };
    chrome.storage.local.set({ slopshield_settings: settingsCache }, refresh);
  }

  toggleEnabled.addEventListener('change', () => {
    saveSettings({ enabled: toggleEnabled.checked });
  });

  toggleStrict.addEventListener('change', () => {
    saveSettings({ strictMode: toggleStrict.checked });
  });

  clearBtn.addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'SLOPSHIELD_CLEAR_CACHE' }, () => refresh());
  });

  manualForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const input = manualInput.value.trim();
    if (!input) return;

    manualBtn.disabled = true;
    manualBtn.textContent = '...';
    manualResult.hidden = true;
    manualResult.textContent = '';

    chrome.runtime.sendMessage({ type: 'SLOPSHIELD_MANUAL_CHECK', input }, (res) => {
      manualBtn.disabled = false;
      manualBtn.textContent = 'Check';

      if (!res || !res.ok) {
        const div = document.createElement('div');
        div.className = 'manual-item';
        div.textContent = (res && res.error) || 'Failed to verify package.';
        manualResult.appendChild(div);
        manualResult.hidden = false;
        return;
      }

      for (const r of res.results) {
        const item = document.createElement('div');
        item.className = `manual-item verdict-${r.verdict.toLowerCase()}`;

        const top = document.createElement('div');
        top.className = 'manual-item-top';
        const left = document.createElement('span');
        left.textContent = r.aliasResolved ? `${r.rawName} → ${r.canonicalName}` : r.canonicalName;
        const right = document.createElement('span');
        right.textContent = `${r.verdict.replace(/_/g, ' ')} · ${r.latencyMs}ms`;
        top.appendChild(left);
        top.appendChild(right);

        const reason = document.createElement('div');
        reason.className = 'manual-item-reason';
        reason.textContent = r.reason || '';

        item.appendChild(top);
        item.appendChild(reason);
        manualResult.appendChild(item);
      }

      manualResult.hidden = false;
      refresh();
    });
  });

  refresh();
})();
