# SlopShield — 4-Layer Browser Extension for Detecting & Mitigating AI Slopsquatting

**SlopShield** is a Chromium Manifest V3 browser extension paired with a local Python verification engine designed to detect and mitigate **package hallucination**, **registered slopsquatting**, and **weaponized `setup.py` supply-chain malware** in AI-generated Python code (Code Llama via Open WebUI, ChatGPT, Claude, or Gemini) **before** installation commands reach the developer's terminal.

> **Current Release:** `v1.0.0` — **Complete 4-Layer Architecture** (Hybrid: runs all 4 layers when the local Python engine is active, and gracefully falls back to standalone browser Layers 1–2 when offline).

---

## 4-Layer Verification Pipeline

1. **Layer 1 — Client-Side DOM Extraction & YAML Alias Reconciliation**
   - Debounced `MutationObserver` (`extension/src/content.js`) monitors `<pre>` and `<code>` blocks during live LLM streaming.
   - Deterministically extracts `pip install` / `pip3 install` / `python -m pip install` / `uv pip install` / `poetry add` commands and Python `import` / `from ... import` statements (`extension/src/extractor.js`).
   - Reconciles **219 Python import aliases** to canonical PyPI package names (`cv2 → opencv-python`, `bs4 → beautifulsoup4`, `PIL → Pillow`, `sklearn → scikit-learn`, `yaml → PyYAML`, etc.) and filters **207 Python stdlib modules** via `extension/data/aliases.yaml`.

2. **Layer 2 — Cross-Ecosystem Registry Verification (PyPI + npm)**
   - Queries the official **PyPI JSON API** (`https://pypi.org/pypi/<name>/json`).
   - On HTTP `404`, automatically cross-checks the **npm Registry** (`https://registry.npmjs.org/<name>`) to distinguish **Cross-Ecosystem Borrowing Errors** (valid Node.js packages hallucinated in Python, e.g. `express`, `react-dom`) from **Unregistered Phantoms** (raw hallucinations) and disables Copy controls immediately.

3. **Layer 3 — Random Forest Metadata Classifier (`engine/features.py`, `engine/train_model.py`)**
   - For packages returning HTTP `200` on PyPI, extracts **22 Temporal, Authenticity, and Morphological features**: package age, release count & frequency, placeholder `0.0.x` version flag, homepage/GitHub presence & repository metrics, author/license/README completeness, character entropy, and banded **Levenshtein edit distance** against popular PyPI packages.
   - Classifies registered packages as **Legitimate** vs. **Suspicious Squat** using a trained `scikit-learn` `RandomForestClassifier` (`engine/models/slopsquat_rf.joblib`).

4. **Layer 4 — Pre-Installation Static AST Analysis (`engine/ast_analyzer.py`)**
   - For packages flagged as suspicious by Layer 3, downloads the PyPI source distribution (`sdist`) into RAM without executing any code and extracts `setup.py` / `pyproject.toml`.
   - Uses Python's built-in `ast` module to detect arbitrary shell execution (`os.system`, `subprocess.*`), obfuscated dynamic execution (`base64.b64decode` + `exec`/`eval`), outbound network exfiltration (`urllib`, `requests`, `socket`), sensitive credential paths (`~/.aws/credentials`, `~/.ssh/`, `.env`), and custom `setuptools` install hooks.
   - When malicious signatures are detected (**Weaponized Slopsquat**), SlopShield quarantines the code block in the browser DOM with a red un-copyable alert displaying the **exact offending line number and code snippet** from `setup.py`.

---

## Project Structure

```text
SlopShield/
├── extension/                       # Load this folder in chrome://extensions
│   ├── manifest.json                # Chromium Manifest V3 (v1.0.0)
│   ├── data/aliases.yaml            # 219 Python aliases & 207 stdlib modules
│   ├── icons/                       # 16px, 48px, 128px PNG icons
│   ├── popup/                       # Engine status, L1-L4 telemetry, p50/p95 & Quick Check
│   └── src/
│       ├── yaml-parser.js           # Zero-dependency YAML parser
│       ├── extractor.js             # Layer 1 extractor & alias reconciler
│       ├── background.js            # Hybrid 4-layer client + standalone L1-L2 fallback
│       ├── content.js               # MutationObserver, Copy blocker & L4 quarantine UI
│       └── content.css              # Verification banners & quarantine styling
├── engine/                          # Local 4-Layer Verification Engine (FastAPI)
│   ├── requirements.txt             # Python dependencies
│   ├── features.py                  # Layer 3 Temporal/Authenticity/Morphological features
│   ├── train_model.py               # Random Forest trainer + 5-fold CV evaluator
│   ├── ast_analyzer.py              # Layer 4 Static AST analyzer (setup.py / pyproject.toml)
│   ├── server.py                    # FastAPI server (http://127.0.0.1:8765)
│   ├── data/
│   │   ├── top_pypi_packages.txt    # Popular PyPI reference list for Levenshtein distance
│   │   └── training_dataset.json    # Reproducible L3 training dataset (live PyPI + synthetic)
│   └── models/
│       ├── slopsquat_rf.joblib      # Trained Random Forest model artifact
│       └── model_meta.json          # 5-fold CV metrics & feature importances
├── demo/
│   └── openwebui-simulator.html     # 7-scenario Code Llama / Open WebUI testbench
├── evaluation/
│   ├── benchmark.py                 # Section III.F evaluation suite (Precision/Recall/F1/FPR/p50/p95)
│   └── benchmark_results.json       # Latest benchmark metrics output
├── tests/
│   └── test_layer1_layer2.mjs       # Automated JS Layer 1–2 unit & live registry tests
├── start_engine.bat                 # One-click Windows launcher for local 4-layer engine
└── README.md
```

---

## Quick Start

### 1. Install the Chrome / Edge Extension
1. Download & extract this repo (or `git clone https://github.com/EstevanKamal/SlopShield.git`).
2. Open **`chrome://extensions`** (or **`edge://extensions`**) and enable **Developer mode**.
3. Click **Load unpacked** and select **`SlopShield/extension`**.
   - *Works immediately in standalone Layers 1–2 mode even before starting Python.*

### 2. Start the Local 4-Layer Verification Engine (Layers 3 & 4)
```bash
pip install -r engine/requirements.txt
python engine/server.py
```
*(On Windows, you can simply double-click `start_engine.bat` after installing requirements.)*
The extension popup will automatically switch to **`4-Layer Engine Online · L3 RF + L4 AST`**.

### 3. Test All 4 Layers on the Open WebUI Simulator
```bash
cd demo
python -m http.server 3000
```
Open **`http://localhost:3000/openwebui-simulator.html`** to verify all 7 scenarios:
- **Scenario 1 (L1–L3):** Legitimate aliases (`cv2`, `bs4`, `PIL`, `yaml`) + stdlib → `VERIFIED`
- **Scenario 2 (L2):** Unregistered phantoms → red `L2 PHANTOM` + Copy disabled
- **Scenario 3 (L2):** Cross-ecosystem npm borrowing (`express`, `react-dom`, `react-router-dom`) → amber `L2 NPM BORROW`
- **Scenario 4 (L3 RF):** Registered placeholder squats (`lodash` & `tailwindcss` `0.0.1` on PyPI) → orange `L3 SQUAT RISK`
- **Scenario 5 (L4 AST):** Safe local weaponized `setup.py` fixture → red quarantined alert pinpointing exact offending lines
- **Scenario 6:** Live token-by-token streaming (`MutationObserver` debounce)
- **Scenario 7:** Custom snippet tester

### 4. Reproduce Evaluation Metrics & Retrain Model
```bash
python engine/train_model.py        # Retrain Random Forest & compute 5-fold CV
python evaluation/benchmark.py      # Run full 4-layer pipeline + AST benchmark
node tests/test_layer1_layer2.mjs   # Run JS Layer 1–2 tests
```

---

## Authors & Academic Context

Developed for the Research Methodology study **"Browser Extension for Detecting and Mitigating Slopsquatting Risks in CodeLlama"** (Cyber Security Program, School of Computer Science, Bina Nusantara University).
