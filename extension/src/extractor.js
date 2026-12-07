/**
 * SlopShield Layer 1 — Deterministic Code Block Extractor & Alias Reconciler
 * Extracts Python installation commands (pip / uv / poetry) and import statements
 * from <pre>/<code> DOM text, then reconciles aliases and stdlib modules via YAML.
 */
(function (root) {
  'use strict';

  // Flags in `pip install` that consume the following argument token
  const PIP_FLAGS_WITH_ARG = new Set([
    '-r', '--requirement',
    '-c', '--constraint',
    '-e', '--editable',
    '-i', '--index-url',
    '--extra-index-url',
    '-f', '--find-links',
    '-t', '--target',
    '--prefix', '--root', '--src',
    '--platform', '--python-version', '--implementation', '--abi',
    '--trusted-host', '--cert', '--client-cert', '--proxy',
    '--cache-dir', '--config-settings', '--global-option', '--install-option',
    '--no-binary', '--only-binary', '--log', '--timeout', '--retries'
  ]);

  const VALID_PKG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
  const VALID_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/;

  function normalizePyPIName(name) {
    return String(name || '')
      .trim()
      .toLowerCase()
      .replace(/[-_.]+/g, '-');
  }

  function stripQuotes(token) {
    const t = token.trim();
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1).trim();
    }
    return t;
  }

  function cleanPipSpec(rawToken) {
    let tok = stripQuotes(rawToken).replace(/[;,]+$/, '');
    if (!tok) return null;

    // Ignore URLs, VCS specs, archives, local paths, and environment markers
    if (
      tok.startsWith('-') ||
      tok.startsWith('.') ||
      tok.startsWith('/') ||
      tok.startsWith('~') ||
      tok.startsWith('$') ||
      tok.includes('://') ||
      tok.startsWith('git+') ||
      tok.endsWith('.whl') ||
      tok.endsWith('.tar.gz') ||
      tok.endsWith('.zip') ||
      tok.endsWith('.txt') ||
      tok.includes('/') ||
      tok.includes('\\')
    ) {
      return null;
    }

    // Strip extras [standard] and version specifiers (==, >=, <=, ~=, !=, <, >, @)
    tok = tok.split(/[=<>!~;@]/)[0].trim();
    tok = tok.replace(/\[[^\]]*\]/g, '').trim();

    if (!tok || !VALID_PKG_RE.test(tok)) return null;
    return tok;
  }

  function tokenizeShellSegment(segment) {
    const tokens = [];
    const re = /"[^"]*"|'[^']*'|[^\s]+/g;
    let m;
    while ((m = re.exec(segment)) !== null) {
      tokens.push(m[0]);
    }
    return tokens;
  }

  function extractFromPipLines(text) {
    const found = [];
    // Join backslash line continuations before splitting into logical lines
    const unfolded = String(text || '').replace(/\\\r?\n/g, ' ');
    const lines = unfolded.split(/\r?\n/);

    for (const rawLine of lines) {
      // Strip shell prompt prefix ($ , > , ! , % ) and inline # comments
      let line = rawLine.trim().replace(/^(\$|%|>|!)\s*/, '');
      if (!line || line.startsWith('#')) continue;

      const commentIdx = line.indexOf(' #');
      if (commentIdx !== -1) {
        line = line.slice(0, commentIdx);
      }

      // Split chained shell commands (&&, ||, ;)
      const segments = line.split(/\s*(?:&&|\|\||;)\s*/);
      for (const seg of segments) {
        const match = seg.match(
          /^(?:(?:sudo\s+)?(?:python3?(?:\.\d+)?\s+-m\s+pip|pip3?(?:\.\d+)?|uv\s+pip)\s+install|poetry\s+add)\s+(.+)$/i
        );
        if (!match) continue;

        const args = tokenizeShellSegment(match[1]);
        let skipNext = false;
        for (const token of args) {
          if (skipNext) {
            skipNext = false;
            continue;
          }
          if (token.startsWith('-')) {
            // Flag with inline "=value" consumes no next token
            if (!token.includes('=') && PIP_FLAGS_WITH_ARG.has(token)) {
              skipNext = true;
            }
            continue;
          }
          const pkg = cleanPipSpec(token);
          if (pkg) {
            found.push({
              rawName: pkg,
              source: 'pip_install',
              statement: seg.trim()
            });
          }
        }
      }
    }

    return found;
  }

  function extractFromPythonImports(text) {
    const found = [];
    const lines = String(text || '').split(/\r?\n/);
    let inTripleQuote = null;

    for (const rawLine of lines) {
      let line = rawLine;

      // Track basic multiline triple-quoted strings so docstrings aren't parsed as imports
      if (inTripleQuote) {
        if (line.includes(inTripleQuote)) {
          inTripleQuote = null;
        }
        continue;
      }
      const trimmed = line.trim();
      if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) {
        const quote = trimmed.slice(0, 3);
        const rest = trimmed.slice(3);
        if (!rest.includes(quote)) {
          inTripleQuote = quote;
        }
        continue;
      }

      if (!trimmed || trimmed.startsWith('#')) continue;

      // Strip trailing inline comments outside simple strings
      const withoutComment = trimmed.replace(/\s+#.*$/, '').trim();

      // Match: from pkg.sub import a, b
      const fromMatch = withoutComment.match(/^from\s+([^\s]+)\s+import\s+.+$/);
      if (fromMatch) {
        const modPath = fromMatch[1].trim();
        // Skip relative imports (from .foo import bar)
        if (modPath.startsWith('.')) continue;
        if (VALID_IDENT_RE.test(modPath)) {
          found.push({
            rawName: modPath,
            source: 'python_import',
            statement: withoutComment
          });
        }
        continue;
      }

      // Match: import a, b as c, d.e
      const impMatch = withoutComment.match(/^import\s+(.+)$/);
      if (impMatch) {
        // Guard against English sentences like "import your data here"
        const clause = impMatch[1].trim();
        if (/[?!]/.test(clause)) continue;

        const parts = clause.split(',');
        for (const part of parts) {
          const item = part.trim();
          const modMatch = item.match(/^([A-Za-z_][A-Za-z0-9_.]*)(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?$/);
          if (modMatch && VALID_IDENT_RE.test(modMatch[1])) {
            found.push({
              rawName: modMatch[1],
              source: 'python_import',
              statement: withoutComment
            });
          }
        }
      }
    }

    return found;
  }

  /**
   * Extract raw package candidates from a code block (Layer 1a: DOM parsing).
   * Deduplicates while prioritizing pip_install over python_import.
   */
  function extractCandidates(codeText) {
    const pipItems = extractFromPipLines(codeText);
    const importItems = extractFromPythonImports(codeText);

    const byKey = new Map();

    for (const item of [...pipItems, ...importItems]) {
      const key = `${item.source === 'pip_install' ? 'pip' : 'imp'}:${item.rawName.toLowerCase()}`;
      if (!byKey.has(key)) {
        byKey.set(key, item);
      }
    }

    return Array.from(byKey.values());
  }

  /**
   * Reconcile a single extracted candidate using YAML alias map & stdlib list (Layer 1b).
   */
  function reconcileCandidate(candidate, aliasConfig) {
    const aliases = (aliasConfig && aliasConfig.aliases) || {};
    const stdlibSet = aliasConfig && aliasConfig.stdlibSet instanceof Set
      ? aliasConfig.stdlibSet
      : new Set((aliasConfig && aliasConfig.stdlib) || []);

    const raw = candidate.rawName;

    // For pip install, treat the token directly as a registry distribution name
    if (candidate.source === 'pip_install') {
      const topLower = raw.toLowerCase();
      return {
        rawName: raw,
        canonicalName: raw,
        normalizedPyPI: normalizePyPIName(raw),
        source: candidate.source,
        statement: candidate.statement,
        aliasResolved: false,
        isStdlib: false,
        npmCandidate: topLower
      };
    }

    // For Python imports: check dotted module path first (e.g., google.genai), then top-level module
    const topLevel = raw.split('.')[0];

    if (stdlibSet.has(topLevel)) {
      return {
        rawName: raw,
        topLevel,
        canonicalName: topLevel,
        normalizedPyPI: normalizePyPIName(topLevel),
        source: candidate.source,
        statement: candidate.statement,
        aliasResolved: false,
        isStdlib: true,
        npmCandidate: topLevel.toLowerCase()
      };
    }

    // Check exact dotted alias (e.g., google.genai -> google-genai)
    if (Object.prototype.hasOwnProperty.call(aliases, raw)) {
      const mapped = aliases[raw];
      return {
        rawName: raw,
        topLevel,
        canonicalName: mapped,
        normalizedPyPI: normalizePyPIName(mapped),
        source: candidate.source,
        statement: candidate.statement,
        aliasResolved: mapped.toLowerCase() !== raw.toLowerCase(),
        isStdlib: false,
        npmCandidate: topLevel.toLowerCase()
      };
    }

    // Check 2-level dotted alias (e.g., google.protobuf.message -> google.protobuf -> protobuf)
    const parts = raw.split('.');
    if (parts.length >= 2) {
      const twoLevel = `${parts[0]}.${parts[1]}`;
      if (Object.prototype.hasOwnProperty.call(aliases, twoLevel)) {
        const mapped = aliases[twoLevel];
        return {
          rawName: raw,
          topLevel,
          canonicalName: mapped,
          normalizedPyPI: normalizePyPIName(mapped),
          source: candidate.source,
          statement: candidate.statement,
          aliasResolved: true,
          isStdlib: false,
          npmCandidate: topLevel.toLowerCase()
        };
      }
    }

    // Check top-level alias (case-sensitive first for PIL/Crypto, then case-insensitive)
    if (Object.prototype.hasOwnProperty.call(aliases, topLevel)) {
      const mapped = aliases[topLevel];
      return {
        rawName: raw,
        topLevel,
        canonicalName: mapped,
        normalizedPyPI: normalizePyPIName(mapped),
        source: candidate.source,
        statement: candidate.statement,
        aliasResolved: mapped.toLowerCase() !== topLevel.toLowerCase(),
        isStdlib: false,
        npmCandidate: topLevel.toLowerCase()
      };
    }

    const lowerMap = aliasConfig && aliasConfig.aliasesLower;
    if (lowerMap && Object.prototype.hasOwnProperty.call(lowerMap, topLevel.toLowerCase())) {
      const mapped = lowerMap[topLevel.toLowerCase()];
      return {
        rawName: raw,
        topLevel,
        canonicalName: mapped,
        normalizedPyPI: normalizePyPIName(mapped),
        source: candidate.source,
        statement: candidate.statement,
        aliasResolved: mapped.toLowerCase() !== topLevel.toLowerCase(),
        isStdlib: false,
        npmCandidate: topLevel.toLowerCase()
      };
    }

    // Unmapped import — proceed to Layer 2 using top-level module name
    return {
      rawName: raw,
      topLevel,
      canonicalName: topLevel,
      normalizedPyPI: normalizePyPIName(topLevel),
      source: candidate.source,
      statement: candidate.statement,
      aliasResolved: false,
      isStdlib: false,
      npmCandidate: topLevel.toLowerCase()
    };
  }

  function buildAliasConfig(parsedYaml) {
    const aliases = (parsedYaml && parsedYaml.aliases) || {};
    const aliasesLower = {};
    for (const [k, v] of Object.entries(aliases)) {
      aliasesLower[k.toLowerCase()] = v;
    }
    const stdlib = Array.isArray(parsedYaml && parsedYaml.stdlib) ? parsedYaml.stdlib : [];
    return {
      aliases,
      aliasesLower,
      stdlib,
      stdlibSet: new Set(stdlib)
    };
  }

  const api = {
    normalizePyPIName,
    extractCandidates,
    reconcileCandidate,
    buildAliasConfig
  };

  root.SlopShieldExtractor = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self);
