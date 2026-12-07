# SlopShield — Browser Extension for Detecting & Mitigating AI Slopsquatting

**SlopShield** is a Chromium Manifest V3 browser extension designed to detect and mitigate **package hallucination** and **slopsquatting** risks in AI-generated Python code (such as Code Llama via Open WebUI, ChatGPT, Claude, or Gemini) **before** installation commands reach the developer's terminal.

> **Current Release:** `v0.2.0` — **MVP (Layer 1 & Layer 2)**
> Next milestones: **Layer 3** (Random Forest metadata classifier for registered squats) and **Layer 4** (Pre-installation static AST analysis of `setup.py` / `pyproject.toml`).

---

## Implemented Architecture (MVP: Layers 1–2)

1. **Layer 1 — Client-Side DOM Extraction & YAML Alias Reconciliation**
   - Uses a debounced `MutationObserver` (`extension/src/content.js`) to inspect `<pre>` / `<code>` blocks as LLMs stream responses.
   - Deterministically extracts `pip install` / `pip3 install` / `python -m pip install` / `uv pip install` / `poetry add` commands and Python `import` / `from ... import` statements (`extension/src/extractor.js`).
   - Reconciles common import aliases against `extension/data/aliases.yaml` (e.g., `cv2 → opencv-python`, `bs4 → beautifulsoup4`, `PIL → Pillow`, `sklearn → scikit-learn`, `yaml → PyYAML`) and filters Python standard library modules (`os`, `json`, `pathlib`, etc.) to minimize false positives.

2. **Layer 2 — Cross-Ecosystem Registry Verification & Active Copy-Blocking**
   - **Primary Check (PyPI JSON API):** Queries `https://pypi.org/pypi/<name>/json` with PEP 503 normalization and an in-memory 15-minute TTL cache (`extension/src/background.js`).
   - **Secondary Check (npm Registry):** When PyPI returns HTTP `404`, automatically queries `https://registry.npmjs.org/<name>` to distinguish **Cross-Ecosystem Borrowing Errors** (valid Node.js package suggested in Python) from **Unregistered Phantoms** (raw LLM hallucinations).
   - **UI Intervention:** Disables copy buttons and intercepts clipboard copy events on `<pre>` blocks containing unregistered phantom packages (with an explicit manual unlock override for researchers).

---

## Project Structure

```text
SlopShield/
├── extension/                  # Load this folder in chrome://extensions
│   ├── manifest.json           # Chromium Manifest V3 config
│   ├── data/aliases.yaml       # Deterministic Python alias & stdlib registry
│   ├── icons/                  # 16px, 48px, 128px PNG icons
│   ├── popup/                  # Telemetry, p50/p95 latency, toggles & quick-check UI
│   └── src/
│       ├── yaml-parser.js      # Zero-dependency YAML parser
│       ├── extractor.js        # Layer 1 code-block extractor & alias reconciler
│       ├── background.js       # Layer 2 PyPI + npm verification service worker
│       ├── content.js          # MutationObserver & copy-blocking UI intervention
│       └── content.css         # Banner & blocked-block styling
├── demo/
│   └── openwebui-simulator.html # Local Code Llama / Open WebUI testbench
├── tests/
│   └── test_layer1_layer2.mjs  # Automated Layer 1 + live Layer 2 test suite
└── README.md
```

---

## Quick Start (Chrome / Edge / Brave — Load Unpacked)

No build step or `npm install` is required:

1. Clone this repository or download & extract the ZIP release.
2. Open **`chrome://extensions`** (or **`edge://extensions`**).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the **`SlopShield/extension`** folder.
5. *(Optional for testing local HTML files)* Click **Details** on SlopShield and enable **Allow access to file URLs**.

### Test with the Open WebUI Simulator

Run a tiny local server in `demo/`:

```bash
cd demo
python -m http.server 3000
```

Then open **`http://localhost:3000/openwebui-simulator.html`** to test:
- **Scenario 1:** Legitimate aliases (`cv2`, `bs4`, `PIL`, `yaml`) + stdlib → `VERIFIED` (0 false positives)
- **Scenario 2:** Unregistered phantom packages → red `BLOCKED` banner + Copy button disabled + Ctrl+C blocked
- **Scenario 3:** Cross-ecosystem borrowing (npm packages in `pip install`) → amber `WARNING`
- **Scenario 4:** Live token-by-token streaming simulation (`MutationObserver` debounce)
- **Scenario 5:** Custom snippet tester

### Run Automated Tests

```bash
node tests/test_layer1_layer2.mjs
```

---

## Sharing SlopShield with Teammates or Reviewers

- **GitHub Repository + Release ZIP (Recommended, Free):** Push the `SlopShield/` folder to GitHub and attach a `.zip` of `extension/` under **GitHub Releases**. Anyone can clone or unzip and load `extension/` via `Load unpacked`.
- **Microsoft Edge Add-ons:** Free developer registration (`$0`) for distributing Manifest V3 packages directly.
- **Chrome Web Store:** Supports **Unlisted** (link-only) or **Public** publishing (one-time `$5 USD` developer fee + Google review).

---

## Roadmap

- [x] **Layer 1:** DOM `<pre>`/`<code>` extraction + deterministic YAML alias & stdlib reconciliation
- [x] **Layer 2:** PyPI JSON API + npm cross-ecosystem verification + active copy blocking + p50/p95 latency telemetry
- [ ] **Layer 3:** Local FastAPI verification engine + Random Forest classifier on PyPI metadata (age, releases, GitHub authenticity, morphology/Levenshtein)
- [ ] **Layer 4:** Safe sdist download + Python `ast` static analysis of `setup.py` / `pyproject.toml` before installation
