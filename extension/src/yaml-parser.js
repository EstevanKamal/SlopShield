/**
 * SlopShield — Lightweight Deterministic YAML Parser (Zero Dependencies)
 * Supports top-level sections containing key: value maps or "- item" lists,
 * comments (# ...), and quoted values. Designed for Manifest V3 compatibility.
 */
(function (root) {
  'use strict';

  function stripInlineComment(line) {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
      } else if (ch === '#' && !inSingle && !inDouble) {
        if (i === 0 || /\s/.test(line[i - 1])) {
          return line.slice(0, i);
        }
      }
    }
    return line;
  }

  function unquote(val) {
    const trimmed = val.trim();
    if (
      (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'"))
    ) {
      return trimmed.slice(1, -1);
    }
    return trimmed;
  }

  function parseSimpleYaml(yamlText) {
    const result = {};
    let currentSection = null;
    const lines = String(yamlText || '').split(/\r?\n/);

    for (const rawLine of lines) {
      const cleaned = stripInlineComment(rawLine);
      if (!cleaned.trim()) continue;

      const indent = cleaned.length - cleaned.trimStart().length;
      const trimmed = cleaned.trim();

      // Top-level section header (e.g. "aliases:" or "stdlib:")
      if (indent === 0 && trimmed.endsWith(':')) {
        currentSection = trimmed.slice(0, -1).trim();
        result[currentSection] = null;
        continue;
      }

      if (!currentSection) continue;

      // List item ("- module_name")
      if (trimmed.startsWith('- ')) {
        if (!Array.isArray(result[currentSection])) {
          result[currentSection] = [];
        }
        result[currentSection].push(unquote(trimmed.slice(2)));
        continue;
      }

      // Key-value pair ("cv2: opencv-python")
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx > 0) {
        if (!result[currentSection] || Array.isArray(result[currentSection])) {
          result[currentSection] = {};
        }
        const key = unquote(trimmed.slice(0, colonIdx));
        const value = unquote(trimmed.slice(colonIdx + 1));
        if (key) {
          result[currentSection][key] = value;
        }
      }
    }

    return result;
  }

  const api = { parseSimpleYaml };
  root.SlopShieldYaml = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self);
