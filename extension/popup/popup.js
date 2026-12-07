/* global chrome */
(function () {
  'use strict';

  const statusPill = document.getElementById('status-pill');
  const engineBar = document.getElementById('engine-bar');
  const engineText = document.getElementById('engine-text');
  const toggleEnabled = document.getElementById('toggle-enabled');
  const toggleEngine = document.getElementById('toggle-engine');
  const toggleStrict = document.getElementById('toggle-strict');
  const manualForm = document.getElementById('manual-form');
  const manualInput = document.getElementById('manual-input');
  const manualBtn = document.getElementById('manual-btn');
  const manualResult = document.getElementById('manual-result');
  const yamlMeta = document.getElementById('yaml-meta');
  const statVerified = document.getElementById('stat-verified');
  const statPhantom = document.getElementById('stat-phantom');
  const statCross = document.getElementById('stat-cross');
  const statSquat = document.getElementById('stat-squat');
  const statWeaponized = document.getElementById('stat-weaponized');
  const statAlias = document.getElementById('stat-alias');
  const latP50 = document.getElementById('lat-p50');
  const latP95 = document.getElementById('lat-p95');
  const cacheCount = document.getElementById('cache-count');
  const recentList = document.getElementById('recent-list');
  const clearBtn = document.getElementById('clear-btn');

  let settingsCache = { enabled: true, strictMode: false, useLocalEngine: true, localEngineUrl: 'http://127.0.0.1:8765' };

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
    toggleEngine.checked = Boolean(res.settings.useLocalEngine);
    toggleStrict.checked = Boolean(res.settings.strictMode);

    statusPill.textContent = res.settings.enabled ? 'Active' : 'Paused';
    statusPill.classList.toggle('is-paused', !res.settings.enabled);

    engineBar.classList.toggle('is-online', Boolean(res.engineOnline));
    if (res.engineOnline) {
      const f1 = res.engineInfo && res.engineInfo.modelMeta && res.engineInfo.modelMeta.macro_f1;
      engineText.textContent = f1
        ? `4-Layer Engine Online · L3 RF (F1 ${(f1 * 100).toFixed(1)}%) + L4 AST`
        : '4-Layer Engine Online · Layers 1–4 Active';
    } else {
      engineText.textContent = 'Local Engine Offline · Running Standalone Layers 1–2';
    }

    yamlMeta.textContent = `${res.aliasCount} aliases · ${res.stdlibCount} stdlib`;
    cacheCount.textContent = String(res.cacheSize || 0);

    const s = res.stats || {};
    statVerified.textContent = String(s.verifiedPyPI || 0);
    statPhantom.textContent = String(s.unregisteredPhantom || 0);
    statCross.textContent = String(s.crossEcosystemBorrowing || 0);
    statSquat.textContent = String(s.suspiciousSquat || 0);
    statWeaponized.textContent = String(s.weaponizedSlopsquat || 0);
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
      li.textContent = 'No risky packages flagged yet.';
      recentList.appendChild(li);
    } else {
      for (const item of recent.slice(0, 8)) {
        const li = document.createElement('li');
        li.className = 'recent-item';

        const pkgSpan = document.createElement('span');
        pkgSpan.className = 'recent-pkg';
        pkgSpan.textContent = item.pkg;

        const tagSpan = document.createElement('span');
        let tagClass = 'tag-cross';
        let tagLabel = 'NPM BORROW';
        if (item.verdict === 'WEAPONIZED_SLOPSQUAT') {
          tagClass = 'tag-weaponized';
          tagLabel = 'L4 WEAPONIZED';
        } else if (item.verdict === 'UNREGISTERED_PHANTOM') {
          tagClass = 'tag-phantom';
          tagLabel = 'L2 PHANTOM';
        } else if (item.verdict === 'SUSPICIOUS_SQUAT') {
          tagClass = 'tag-squat';
          tagLabel = 'L3 SQUAT';
        }
        tagSpan.className = `recent-tag ${tagClass}`;
        tagSpan.textContent = tagLabel;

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

  toggleEnabled.addEventListener('change', () => saveSettings({ enabled: toggleEnabled.checked }));
  toggleEngine.addEventListener('change', () => saveSettings({ useLocalEngine: toggleEngine.checked }));
  toggleStrict.addEventListener('change', () => saveSettings({ strictMode: toggleStrict.checked }));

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
        right.textContent = `L${r.layer} · ${r.verdict.replace(/_/g, ' ')} · ${r.latencyMs}ms`;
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
