"""
SlopShield Layer 3 — Random Forest Classifier Trainer
Builds a reproducible metadata dataset (live legitimate PyPI packages + live
observed PyPI placeholder/squat packages + calibrated synthetic slopsquat
distributions modeled on RM SlopSquating Section III.D), trains a scikit-learn
RandomForestClassifier, evaluates via 5-fold stratified CV, and exports the
model to engine/models/slopsquat_rf.joblib.
"""

from __future__ import annotations

import json
import math
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Tuple

import httpx
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from features import (
    FEATURE_NAMES,
    extract_features_from_pypi,
    feature_dict_to_vector,
    min_levenshtein_to_top,
    normalize_pypi_name,
    shannon_entropy,
)

ENGINE_DIR = Path(__file__).resolve().parent
DATA_DIR = ENGINE_DIR / "data"
MODELS_DIR = ENGINE_DIR / "models"
DATASET_PATH = DATA_DIR / "training_dataset.json"
MODEL_PATH = MODELS_DIR / "slopsquat_rf.joblib"
META_PATH = MODELS_DIR / "model_meta.json"

# Diverse real legitimate PyPI packages (major + medium + niche authentic libraries)
LEGIT_PYPI_SEED = [
    "requests", "urllib3", "httpx", "aiohttp", "flask", "fastapi", "django",
    "uvicorn", "starlette", "pydantic", "sqlalchemy", "numpy", "pandas",
    "scipy", "scikit-learn", "matplotlib", "pillow", "pyyaml", "beautifulsoup4",
    "lxml", "pytest", "black", "ruff", "mypy", "click", "typer", "rich", "tqdm",
    "cryptography", "pyjwt", "bcrypt", "paramiko", "redis", "pymongo", "celery",
    "boto3", "jinja2", "openpyxl", "pypdf", "python-docx", "python-dotenv",
    "python-dateutil", "psutil", "loguru", "watchdog", "schedule", "faker",
    "tenacity", "cachetools", "arrow", "pendulum", "tabulate", "colorama",
    "pygments", "markdown", "packaging", "attrs", "jsonschema", "certifi",
    "chardet", "idna", "six", "setuptools", "wheel", "pip", "virtualenv",
    "gradio", "streamlit", "polars", "duckdb", "orjson", "msgpack", "toml",
    "alembic", "marshmallow", "dnspython", "websockets", "pyserial", "pyotp",
    "rapidfuzz", "humanize", "babel", "tldextract", "validators", "pycountry",
]

# Real PyPI low-quality / placeholder / cross-ecosystem squatted look-alikes observed live
SQUAT_PYPI_SEED = [
    "lodash", "tailwindcss", "axios", "jquery", "reactjs", "vuejs", "angularjs",
    "nextjs", "nestjs", "nodemon", "eslint", "prettier", "webpack", "vite",
]

# Realistic hallucinated slopsquat package names (Code Llama style, >2 edits from top PyPI)
SYNTHETIC_SLOPSQUAT_NAMES = [
    "huggingface-cli-helper", "py-fast-quantum-matrix", "langchain-auto-guard",
    "openai-prompt-shield", "torch-vision-accelerator", "fastapi-jwt-helper-pro",
    "sklearn-auto-tuner-x", "pandas-smart-cleaner", "flask-oauth2-easy",
    "django-rest-automagic", "crypto-aes-simple-helper", "pdf-table-extractor-pro",
    "cv2-face-mesh-utils", "selenium-stealth-driver-v2", "scrapy-cloud-bypass",
    "sql-query-optimizer-py", "numpy-gpu-bridge-lite", "aws-s3-quick-sync",
    "redis-async-pool-helper", "docker-compose-validator", "k8s-manifest-linter-py",
    "jwt-secure-validator", "dotenv-vault-loader", "yaml-schema-guard",
    "graphql-auto-client-py", "grpc-stub-generator-lite", "bert-sentiment-fast",
    "whisper-live-transcribe-py", "ollama-python-wrapper-pro", "codellama-helper-sdk",
    "reqeusts-helper", "beautifullsoup4", "numppy-utils", "pandsa-core",
    "scikit-leran-ext", "pyyaml-safe-loader", "opencv-python-fast", "pil-image-tools",
    "fastapi-cors-shield", "uvicorn-worker-manager", "pytest-async-mock-pro",
    "matplotlib-dark-theme", "seaborn-pro-charts", "plotly-dash-magic",
    "sqlalchemy-auto-migrate", "psycopg2-pool-helper", "pymongo-orm-simple",
    "celery-cron-scheduler", "boto3-s3-uploader-easy", "paramiko-ssh-tunnel-pro",
    "cryptography-fernet-easy", "pyjwt-auth-middleware", "httpx-retry-client",
    "aiohttp-proxy-pool", "playwright-captcha-helper", "bs4-table-parser-pro",
    "lxml-xpath-helper", "openpyxl-chart-builder", "pypdf-ocr-merger",
    "docx-template-filler", "rich-cli-dashboard", "typer-auto-docs",
    "click-color-logger", "loguru-slack-notifier", "psutil-gpu-monitor",
    "watchdog-auto-reload", "schedule-cron-parser", "faker-indonesian-data",
    "polars-sql-connector", "duckdb-parquet-sync", "streamlit-auth-guard",
    "gradio-chat-memory", "transformers-quant-helper", "diffusers-lora-merger",
    "chromadb-rag-pipeline", "faiss-hybrid-search", "tiktoken-cost-tracker",
    "anthropic-claude-tools", "gemini-vision-helper", "langchain-pdf-chat",
]


def _fetch_one_pypi(client: httpx.Client, name: str, label: int) -> Dict[str, Any] | None:
    norm = normalize_pypi_name(name)
    try:
        r = client.get(f"https://pypi.org/pypi/{norm}/json", timeout=8.0)
        if r.status_code != 200:
            return None
        data = r.json()
        feat = extract_features_from_pypi(name, data)
        # For SQUAT_PYPI_SEED, only include genuine low-quality/placeholder entries
        # (<= 5 releases or placeholder 0.0.x version or no GitHub/young age)
        if label == 1:
            if feat["release_count"] > 5 and feat["has_github_repo"] == 1.0 and feat["package_age_days"] > 730:
                return None
        return {
            "name": norm,
            "label": label,
            "origin": "live_pypi",
            "features": feat,
        }
    except Exception:
        return None


def fetch_real_pypi_samples(client: httpx.Client, names: List[str], label: int) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = {pool.submit(_fetch_one_pypi, client, name, label): name for name in names}
        for fut in as_completed(futures):
            row = fut.result()
            if row is not None:
                rows.append(row)
    rows.sort(key=lambda r: r["name"])
    return rows


def generate_synthetic_slopsquats(rng: random.Random, count: int = 130) -> List[Dict[str, Any]]:
    """
    Generates calibrated slopsquatting metadata feature records grounded in
    empirical studies cited in RM SlopSquating (fresh registration, 1-2 releases,
    placeholder versions, sparse/missing authenticity signals, and novel names
    with edit distance > 2 from top PyPI packages).
    """
    rows: List[Dict[str, Any]] = []
    for i in range(count):
        base_name = SYNTHETIC_SLOPSQUAT_NAMES[i % len(SYNTHETIC_SLOPSQUAT_NAMES)]
        if i >= len(SYNTHETIC_SLOPSQUAT_NAMES):
            base_name = f"{base_name}-{rng.choice(['py', 'lib', 'sdk', 'core', 'tool', 'v2', 'pro'])}"
        norm = normalize_pypi_name(base_name)
        is_top, min_lev = min_levenshtein_to_top(norm)

        # Two sub-profiles: (a) brand-new slopsquat (70%), (b) low-effort parked/placeholder squat (30%)
        is_fresh = rng.random() < 0.72
        if is_fresh:
            age_days = round(rng.uniform(0.5, 45.0), 2)
            release_count = float(rng.choice([1, 1, 1, 2, 2, 3]))
            days_since_last = round(rng.uniform(0.0, min(age_days, 20.0)), 2)
            is_placeholder = 1.0 if rng.random() < 0.65 else 0.0
        else:
            age_days = round(rng.uniform(45.0, 900.0), 2)
            release_count = float(rng.choice([1, 1, 2]))
            days_since_last = round(rng.uniform(age_days * 0.6, age_days), 2)
            is_placeholder = 1.0 if rng.random() < 0.85 else 0.0

        has_gh = 1.0 if rng.random() < 0.18 else 0.0
        # Match fast PyPI-only inference mode (github metrics default to 0.0 unless live GitHub lookup enabled)
        stars = 0
        forks = 0
        issues = 0
        has_homepage = 1.0 if (has_gh or rng.random() < 0.20) else 0.0
        has_author = 1.0 if rng.random() < 0.45 else 0.0
        has_license = 1.0 if rng.random() < 0.25 else 0.0
        summary_len = float(rng.choice([0, 0, 12, 24, 38, 52]))
        desc_len = rng.choice([0, 0, 25, 60, 140, 220])
        classifier_cnt = float(rng.choice([0, 0, 0, 1, 2]))

        feat = {
            "package_age_days": age_days,
            "release_count": release_count,
            "release_frequency_per_month": round(release_count / max(age_days / 30.0, 1.0), 4),
            "days_since_last_release": days_since_last,
            "is_placeholder_version": is_placeholder,
            "has_valid_homepage": has_homepage,
            "has_github_repo": has_gh,
            "github_stars_log": round(math.log1p(stars), 4),
            "github_forks_log": round(math.log1p(forks), 4),
            "github_open_issues_log": round(math.log1p(issues), 4),
            "has_author_or_maintainer": has_author,
            "has_license": has_license,
            "summary_length": summary_len,
            "description_length_log": round(math.log1p(desc_len), 4),
            "classifier_count": classifier_cnt,
            "has_wheel_or_sdist_files": 1.0,
            "name_length": float(len(norm)),
            "char_entropy": round(shannon_entropy(norm), 4),
            "separator_count": float(norm.count("-")),
            "digit_ratio": round(sum(ch.isdigit() for ch in norm) / max(len(norm), 1), 4),
            "is_in_top_pypi": float(is_top),
            "min_levenshtein_top_pypi": float(min_lev),
        }
        rows.append({
            "name": norm,
            "label": 1,
            "origin": "synthetic_slopsquat",
            "features": feat,
        })
    return rows


def generate_smaller_legit_augmentations(rng: random.Random, count: int = 55) -> List[Dict[str, Any]]:
    """
    Adds realistic smaller-but-legitimate PyPI community packages (not in top-1000,
    established age, valid homepage/GitHub, real README, license & classifiers)
    so the classifier doesn't overfit solely to `is_in_top_pypi`.
    """
    prefixes = ["py", "fast", "mini", "micro", "open", "simple", "clean", "data", "geo", "bio", "net"]
    nouns = ["parser", "schema", "codec", "graph", "table", "metric", "ledger", "canvas", "query", "router", "client"]
    rows: List[Dict[str, Any]] = []
    for i in range(count):
        name = f"{prefixes[i % len(prefixes)]}-{nouns[(i * 3) % len(nouns)]}-{i + 10}"
        norm = normalize_pypi_name(name)
        is_top, min_lev = min_levenshtein_to_top(norm)

        age_days = round(rng.uniform(180.0, 2200.0), 2)
        release_count = float(rng.randint(5, 42))
        days_since_last = round(rng.uniform(2.0, min(age_days, 320.0)), 2)
        has_gh = 1.0 if rng.random() < 0.88 else 0.0
        # Match fast PyPI-only inference mode (github metrics default to 0.0 unless live GitHub lookup enabled)
        stars = 0
        forks = 0
        issues = 0

        feat = {
            "package_age_days": age_days,
            "release_count": release_count,
            "release_frequency_per_month": round(release_count / max(age_days / 30.0, 1.0), 4),
            "days_since_last_release": days_since_last,
            "is_placeholder_version": 0.0,
            "has_valid_homepage": 1.0,
            "has_github_repo": has_gh,
            "github_stars_log": round(math.log1p(stars), 4),
            "github_forks_log": round(math.log1p(forks), 4),
            "github_open_issues_log": round(math.log1p(issues), 4),
            "has_author_or_maintainer": 1.0,
            "has_license": 1.0,
            "summary_length": float(rng.randint(35, 120)),
            "description_length_log": round(math.log1p(rng.randint(800, 9500)), 4),
            "classifier_count": float(rng.randint(4, 15)),
            "has_wheel_or_sdist_files": 1.0,
            "name_length": float(len(norm)),
            "char_entropy": round(shannon_entropy(norm), 4),
            "separator_count": float(norm.count("-")),
            "digit_ratio": round(sum(ch.isdigit() for ch in norm) / max(len(norm), 1), 4),
            "is_in_top_pypi": float(is_top),
            "min_levenshtein_top_pypi": float(min_lev),
        }
        rows.append({
            "name": norm,
            "label": 0,
            "origin": "synthetic_legit_community",
            "features": feat,
        })
    return rows


def build_or_load_dataset(refresh: bool = False) -> List[Dict[str, Any]]:
    if DATASET_PATH.exists() and not refresh:
        return json.loads(DATASET_PATH.read_text(encoding="utf-8"))

    rng = random.Random(42)
    print("Fetching real PyPI metadata for legitimate & placeholder/squat seed packages...")
    with httpx.Client(headers={"Accept": "application/json"}) as client:
        legit_live = fetch_real_pypi_samples(client, LEGIT_PYPI_SEED, label=0)
        squat_live = fetch_real_pypi_samples(client, SQUAT_PYPI_SEED, label=1)

    print(f"  Live legitimate PyPI samples: {len(legit_live)}")
    print(f"  Live placeholder/squat PyPI samples: {len(squat_live)}")

    legit_comm = generate_smaller_legit_augmentations(rng, count=55)
    squat_synth = generate_synthetic_slopsquats(rng, count=130)

    dataset = legit_live + legit_comm + squat_live + squat_synth
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    DATASET_PATH.write_text(json.dumps(dataset, indent=2), encoding="utf-8")
    print(f"Saved training dataset ({len(dataset)} rows) -> {DATASET_PATH}")
    return dataset


def train_and_save(refresh_dataset: bool = False) -> Tuple[RandomForestClassifier, Dict[str, Any]]:
    dataset = build_or_load_dataset(refresh=refresh_dataset)

    X = np.array([feature_dict_to_vector(row["features"]) for row in dataset], dtype=np.float64)
    y = np.array([int(row["label"]) for row in dataset], dtype=np.int32)

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=10,
        min_samples_leaf=2,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1,
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    y_pred = cross_val_predict(clf, X, y, cv=cv)

    cm = confusion_matrix(y, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp) / max(float(fp + tn), 1.0)
    precision = float(precision_score(y, y_pred, zero_division=0))
    recall = float(recall_score(y, y_pred, zero_division=0))
    macro_f1 = float(f1_score(y, y_pred, average="macro", zero_division=0))

    print("\n=== Layer 3 Random Forest 5-Fold Stratified CV ===")
    print(classification_report(y, y_pred, target_names=["Legitimate (0)", "Suspicious Squat (1)"], digits=4))
    print(f"Confusion Matrix: TN={tn}, FP={fp}, FN={fn}, TP={tp} | FPR={fpr:.4f} | Macro F1={macro_f1:.4f}")

    # Fit final model on full dataset
    clf.fit(X, y)

    importances = sorted(
        zip(FEATURE_NAMES, [round(float(v), 4) for v in clf.feature_importances_]),
        key=lambda x: x[1],
        reverse=True,
    )

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, MODEL_PATH)

    meta = {
        "model_type": "RandomForestClassifier",
        "n_estimators": 200,
        "max_depth": 10,
        "feature_names": FEATURE_NAMES,
        "dataset_size": len(dataset),
        "class_counts": {
            "legitimate": int((y == 0).sum()),
            "suspicious_squat": int((y == 1).sum()),
        },
        "origin_counts": {
            origin: sum(1 for r in dataset if r["origin"] == origin)
            for origin in sorted({r["origin"] for r in dataset})
        },
        "cv_5fold": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "macro_f1": round(macro_f1, 4),
            "fpr": round(fpr, 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        },
        "top_features": importances[:10],
    }
    META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"\nSaved model -> {MODEL_PATH}")
    print(f"Saved metadata -> {META_PATH}")
    return clf, meta


if __name__ == "__main__":
    train_and_save(refresh_dataset=False)
