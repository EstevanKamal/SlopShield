/**
 * SlopShield Content Script (Layer 1 DOM Observer + Pre-Installation UI Intervention)
 * Watches <pre>/<code> blocks via MutationObserver, debounces streaming LLM output,
 * delegates Layer 1b + Layer 2 verification to the background worker, renders
 * risk badges, and disables copy controls for hallucinated packages.
 */
/* global chrome, SlopShieldExtractor */

(function () {
  'use strict';

  const STREAM_DEBOUNCE_MS = 650;
  const BLOCK_STATE = new WeakMap(); // preEl -> { hash, timer, banner, locked, disabledButtons, results }

  let currentSettings = {
    enabled: true,
    strictMode: false
  };

  function simpleHash(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16);
  }

  function getCodeText(preEl) {
    const codeEl = preEl.querySelector('code');
    const target = codeEl || preEl;
    return (target.innerText || target.textContent || '').trim();
  }

  function findCopyButtons(preEl) {
    const found = new Set();

    function scanContainer(container) {
      if (!container) return;
      const buttons = container.querySelectorAll('button');
      for (const btn of buttons) {
        if (btn.closest('.slopshield-banner')) continue;
        const label = [
          btn.getAttribute('aria-label') || '',
          btn.getAttribute('title') || '',
          btn.className || '',
          btn.textContent || ''
        ].join(' ').toLowerCase();

        if (/\bcopy\b|copy-code|salin|clipboard/.test(label)) {
          found.add(btn);
        }
      }
    }

    // Check inside <pre> itself, immediate parent wrapper, and grandparent wrapper (Open WebUI / ChatGPT / Claude)
    scanContainer(preEl);
    if (preEl.parentElement && preEl.parentElement.querySelectorAll('pre').length === 1) {
      scanContainer(preEl.parentElement);
      const grand = preEl.parentElement.parentElement;
      if (grand && grand.querySelectorAll('pre').length === 1) {
        scanContainer(grand);
      }
    }

    return Array.from(found);
  }

  function setCopyProtection(preEl, state, shouldBlock, reasonText) {
    // Restore previous button states first
    if (state.disabledButtons && state.disabledButtons.length > 0) {
      for (const entry of state.disabledButtons) {
        entry.btn.disabled = entry.wasDisabled;
        entry.btn.classList.remove('slopshield-disabled-copy');
        if (entry.oldTitle === null) {
          entry.btn.removeAttribute('title');
        } else {
          entry.btn.setAttribute('title', entry.oldTitle);
        }
      }
      state.disabledButtons = [];
    }

    if (shouldBlock) {
      state.locked = true;
      preEl.classList.add('slopshield-blocked-pre');
      preEl.setAttribute('data-slopshield-blocked', 'true');

      const copyButtons = findCopyButtons(preEl);
      state.disabledButtons = copyButtons.map((btn) => {
        const entry = {
          btn,
          wasDisabled: btn.disabled,
          oldTitle: btn.getAttribute('title')
        };
        btn.disabled = true;
        btn.classList.add('slopshield-disabled-copy');
        btn.setAttribute('title', `Blocked by SlopShield: ${reasonText}`);
        return entry;
      });
    } else {
      state.locked = false;
      preEl.classList.remove('slopshield-blocked-pre');
      preEl.removeAttribute('data-slopshield-blocked');
    }
  }

  function attachClipboardGuard(preEl) {
    if (preEl.dataset.slopshieldGuarded === '1') return;
    preEl.dataset.slopshieldGuarded = '1';

    const intercept = (ev) => {
      const state = BLOCK_STATE.get(preEl);
      if (state && state.locked) {
        ev.preventDefault();
        ev.stopPropagation();
        if (state.banner) {
          state.banner.classList.remove('slopshield-pulse');
          // Trigger reflow to replay pulse feedback
          void state.banner.offsetWidth;
          state.banner.classList.add('slopshield-pulse');
        }
      }
    };

    preEl.addEventListener('copy', intercept, true);
    preEl.addEventListener('cut', intercept, true);
  }

  function getOrCreateBanner(preEl, state) {
    if (state.banner && state.banner.isConnected) {
      return state.banner;
    }
    const banner = document.createElement('div');
    banner.className = 'slopshield-banner';
    banner.setAttribute('role', 'region');
    banner.setAttribute('aria-label', 'SlopShield Package Verification');

    if (preEl.parentNode) {
      preEl.parentNode.insertBefore(banner, preEl);
    }
    state.banner = banner;
    return banner;
  }

  function removeBanner(preEl, state) {
    setCopyProtection(preEl, state, false, '');
    if (state.banner && state.banner.isConnected) {
      state.banner.remove();
    }
    state.banner = null;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderScanningBanner(preEl, state, candidateCount) {
    const banner = getOrCreateBanner(preEl, state);
    banner.className = 'slopshield-banner slopshield-state-scanning';
    banner.textContent = '';

    const row = el('div', 'slopshield-row');
    const left = el('div', 'slopshield-title-group');
    left.appendChild(el('span', 'slopshield-badge slopshield-badge-scan', 'SlopShield'));
    left.appendChild(
      el('span', 'slopshield-headline', `Checking ${candidateCount} package${candidateCount > 1 ? 's' : ''} against PyPI & npm...`)
    );
    row.appendChild(left);
    banner.appendChild(row);
  }

  function renderResultBanner(preEl, state, results, totalLatencyMs) {
    const phantoms = results.filter((r) => r.verdict === 'UNREGISTERED_PHANTOM');
    const crossEco = results.filter((r) => r.verdict === 'CROSS_ECOSYSTEM_BORROWING');
    const errors = results.filter((r) => r.verdict === 'CHECK_ERROR');
    const verified = results.filter((r) => r.verdict === 'VERIFIED_PYPI');
    const stdlib = results.filter((r) => r.verdict === 'STDLIB');

    let overallState = 'safe';
    let headline = `All ${verified.length + stdlib.length} package${verified.length + stdlib.length > 1 ? 's' : ''} verified`;
    let shouldBlock = false;
    let blockReason = '';

    if (phantoms.length > 0) {
      overallState = 'danger';
      headline = `Slopsquatting Risk: ${phantoms.length} unregistered phantom package${phantoms.length > 1 ? 's' : ''} detected — Copy Disabled`;
      shouldBlock = true;
      blockReason = `Unregistered phantom package (${phantoms.map((p) => p.canonicalName).join(', ')})`;
    } else if (crossEco.length > 0) {
      overallState = 'warning';
      headline = currentSettings.strictMode
        ? `Cross-Ecosystem Borrowing (${crossEco.length} npm package${crossEco.length > 1 ? 's' : ''} in Python) — Copy Disabled (Strict Mode)`
        : `Cross-Ecosystem Borrowing Warning: ${crossEco.length} package${crossEco.length > 1 ? 's' : ''} found on npm, not PyPI`;
      shouldBlock = Boolean(currentSettings.strictMode);
      blockReason = `Cross-ecosystem npm package (${crossEco.map((p) => p.canonicalName).join(', ')})`;
    } else if (errors.length > 0) {
      overallState = 'unknown';
      headline = `Verification incomplete (${errors.length} network check failed)`;
    }

    setCopyProtection(preEl, state, shouldBlock, blockReason);

    const banner = getOrCreateBanner(preEl, state);
    banner.className = `slopshield-banner slopshield-state-${overallState}`;
    banner.textContent = '';

    // Top summary row
    const topRow = el('div', 'slopshield-row');
    const titleGroup = el('div', 'slopshield-title-group');
    const shieldLabel = overallState === 'danger'
      ? 'BLOCKED'
      : overallState === 'warning'
        ? 'WARNING'
        : overallState === 'safe'
          ? 'VERIFIED'
          : 'NOTICE';

    titleGroup.appendChild(el('span', `slopshield-badge slopshield-badge-${overallState}`, `SlopShield · ${shieldLabel}`));
    titleGroup.appendChild(el('span', 'slopshield-headline', headline));
    topRow.appendChild(titleGroup);

    const metaGroup = el('div', 'slopshield-meta-group');
    metaGroup.appendChild(el('span', 'slopshield-latency', `${totalLatencyMs} ms`));

    const detailsToggle = el('button', 'slopshield-btn slopshield-btn-ghost', 'Details');
    detailsToggle.type = 'button';
    metaGroup.appendChild(detailsToggle);

    if (shouldBlock) {
      const unlockBtn = el('button', 'slopshield-btn slopshield-btn-override', 'Unlock Copy');
      unlockBtn.type = 'button';
      unlockBtn.addEventListener('click', () => {
        if (state.locked) {
          setCopyProtection(preEl, state, false, '');
          unlockBtn.textContent = 'Re-lock Copy';
          banner.classList.add('slopshield-unlocked');
        } else {
          setCopyProtection(preEl, state, true, blockReason);
          unlockBtn.textContent = 'Unlock Copy';
          banner.classList.remove('slopshield-unlocked');
        }
      });
      metaGroup.appendChild(unlockBtn);
    }

    topRow.appendChild(metaGroup);
    banner.appendChild(topRow);

    // Package pills row
    const pillsRow = el('div', 'slopshield-pills');
    for (const r of results) {
      const pill = el('span', `slopshield-pill slopshield-pill-${r.verdict.toLowerCase()}`);
      let icon = '•';
      let tag = '';
      if (r.verdict === 'VERIFIED_PYPI') {
        icon = '✓';
        tag = r.pypi && r.pypi.version ? ` v${r.pypi.version}` : '';
      } else if (r.verdict === 'UNREGISTERED_PHANTOM') {
        icon = '✖';
        tag = ' · 404 PyPI & npm';
      } else if (r.verdict === 'CROSS_ECOSYSTEM_BORROWING') {
        icon = '⚠';
        tag = ' · npm only';
      } else if (r.verdict === 'STDLIB') {
        icon = '○';
        tag = ' · stdlib';
      } else {
        icon = '?';
        tag = ' · error';
      }

      const displayName = r.aliasResolved
        ? `${r.rawName} → ${r.canonicalName}`
        : r.canonicalName;

      pill.textContent = `${icon} ${displayName}${tag}`;
      pill.title = r.reason || '';
      pillsRow.appendChild(pill);
    }
    banner.appendChild(pillsRow);

    // Collapsible details panel (auto-expanded when threats exist)
    const detailsPanel = el('div', 'slopshield-details');
    const autoOpen = phantoms.length > 0 || crossEco.length > 0;
    detailsPanel.hidden = !autoOpen;
    detailsToggle.textContent = autoOpen ? 'Hide Details' : 'Details';

    detailsToggle.addEventListener('click', () => {
      detailsPanel.hidden = !detailsPanel.hidden;
      detailsToggle.textContent = detailsPanel.hidden ? 'Details' : 'Hide Details';
    });

    for (const r of results) {
      const item = el('div', 'slopshield-detail-item');
      const head = el('div', 'slopshield-detail-head');
      const nameTxt = r.aliasResolved ? `${r.rawName} → ${r.canonicalName}` : r.canonicalName;
      head.appendChild(el('strong', 'slopshield-detail-name', nameTxt));
      head.appendChild(
        el(
          'span',
          'slopshield-detail-meta',
          `${r.source === 'pip_install' ? 'pip install' : 'python import'} · Layer ${r.layer} · ${r.latencyMs} ms${r.cached ? ' (cached)' : ''}`
        )
      );
      item.appendChild(head);
      item.appendChild(el('div', 'slopshield-detail-reason', r.reason || ''));

      if (r.pypi && r.pypi.pypiUrl) {
        const extra = el('div', 'slopshield-detail-links');
        const link = document.createElement('a');
        link.href = r.pypi.pypiUrl;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = `PyPI: ${r.pypi.name} (${r.pypi.releaseCount} releases${r.pypi.ageDays !== null ? `, ${r.pypi.ageDays}d old` : ''})`;
        extra.appendChild(link);
        item.appendChild(extra);
      } else if (r.npm && r.npm.npmUrl) {
        const extra = el('div', 'slopshield-detail-links');
        const link = document.createElement('a');
        link.href = r.npm.npmUrl;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = `npm Registry: ${r.npm.name}${r.npm.version ? ` v${r.npm.version}` : ''}`;
        extra.appendChild(link);
        item.appendChild(extra);
      }

      detailsPanel.appendChild(item);
    }

    banner.appendChild(detailsPanel);
  }

  function evaluateCodeBlock(preEl) {
    if (!currentSettings.enabled) return;
    if (!preEl || !preEl.isConnected) return;
    if (preEl.closest('.slopshield-banner')) return;

    const codeText = getCodeText(preEl);
    if (!codeText || codeText.length < 6) return;

    const hash = simpleHash(codeText);
    let state = BLOCK_STATE.get(preEl);
    if (!state) {
      state = { hash: null, timer: null, banner: null, locked: false, disabledButtons: [], results: null };
      BLOCK_STATE.set(preEl, state);
    }

    if (state.hash === hash && state.results) {
      return;
    }

    const candidates = SlopShieldExtractor.extractCandidates(codeText);
    if (candidates.length === 0) {
      if (state.banner) {
        removeBanner(preEl, state);
      }
      state.hash = hash;
      state.results = null;
      return;
    }

    state.hash = hash;
    attachClipboardGuard(preEl);
    renderScanningBanner(preEl, state, candidates.length);

    chrome.runtime.sendMessage(
      {
        type: 'SLOPSHIELD_VERIFY',
        candidates,
        pageHost: window.location.host || 'local-file'
      },
      (response) => {
        if (chrome.runtime.lastError || !response || !response.ok) {
          return;
        }
        // Ignore stale response if code block mutated again during fetch
        if (state.hash !== hash || !preEl.isConnected) return;
        state.results = response.results;
        renderResultBanner(preEl, state, response.results, response.totalLatencyMs);
      }
    );
  }

  function scheduleCodeBlock(preEl) {
    if (!currentSettings.enabled) return;
    if (!preEl || !preEl.isConnected || preEl.closest('.slopshield-banner')) return;

    let state = BLOCK_STATE.get(preEl);
    if (!state) {
      state = { hash: null, timer: null, banner: null, locked: false, disabledButtons: [], results: null };
      BLOCK_STATE.set(preEl, state);
    }

    if (state.timer) {
      clearTimeout(state.timer);
    }
    state.timer = setTimeout(() => {
      state.timer = null;
      evaluateCodeBlock(preEl);
    }, STREAM_DEBOUNCE_MS);
  }

  function scanAllCodeBlocks(immediate = false) {
    const preBlocks = document.querySelectorAll('pre');
    for (const preEl of preBlocks) {
      if (immediate) {
        evaluateCodeBlock(preEl);
      } else {
        scheduleCodeBlock(preEl);
      }
    }
  }

  function clearAllBanners() {
    const preBlocks = document.querySelectorAll('pre');
    for (const preEl of preBlocks) {
      const state = BLOCK_STATE.get(preEl);
      if (state) {
        if (state.timer) clearTimeout(state.timer);
        removeBanner(preEl, state);
        state.hash = null;
        state.results = null;
      }
    }
  }

  function startObserver() {
    const observer = new MutationObserver((mutations) => {
      if (!currentSettings.enabled) return;

      const touchedPres = new Set();
      for (const m of mutations) {
        if (m.target && m.target.nodeType === Node.ELEMENT_NODE) {
          if (m.target.closest('.slopshield-banner')) continue;
          const parentPre = m.target.closest('pre');
          if (parentPre) {
            touchedPres.add(parentPre);
          }
        } else if (m.target && m.target.nodeType === Node.TEXT_NODE && m.target.parentElement) {
          if (m.target.parentElement.closest('.slopshield-banner')) continue;
          const parentPre = m.target.parentElement.closest('pre');
          if (parentPre) {
            touchedPres.add(parentPre);
          }
        }

        if (m.addedNodes && m.addedNodes.length > 0) {
          for (const node of m.addedNodes) {
            if (node.nodeType !== Node.ELEMENT_NODE) continue;
            if (node.classList && node.classList.contains('slopshield-banner')) continue;
            if (node.tagName === 'PRE') {
              touchedPres.add(node);
            } else if (node.querySelectorAll) {
              node.querySelectorAll('pre').forEach((p) => touchedPres.add(p));
            }
          }
        }
      }

      for (const preEl of touchedPres) {
        scheduleCodeBlock(preEl);
      }
    });

    observer.observe(document.body || document.documentElement, {
      childList: true,
      subtree: true,
      characterData: true
    });
  }

  chrome.storage.local.get(['slopshield_settings'], (stored) => {
    if (stored && stored.slopshield_settings) {
      currentSettings = { ...currentSettings, ...stored.slopshield_settings };
    }
    startObserver();
    if (currentSettings.enabled) {
      scanAllCodeBlocks(true);
    }
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local' || !changes.slopshield_settings) return;
    currentSettings = { ...currentSettings, ...(changes.slopshield_settings.newValue || {}) };
    if (!currentSettings.enabled) {
      clearAllBanners();
    } else {
      // Force re-render with updated strictMode or enabled setting
      document.querySelectorAll('pre').forEach((preEl) => {
        const state = BLOCK_STATE.get(preEl);
        if (state) state.hash = null;
      });
      scanAllCodeBlocks(true);
    }
  });
})();
