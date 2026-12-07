"""
SlopShield Layer 3 — PyPI Metadata Feature Extractor
Extracts Temporal, Authenticity, and Morphological features from PyPI JSON API
metadata (and optional GitHub repository metrics) matching Section III.D.1 of
the SlopShield paper.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DATA_DIR = Path(__file__).resolve().parent / "data"
TOP_PYPI_FILE = DATA_DIR / "top_pypi_packages.txt"

FEATURE_NAMES: List[str] = [
    # Temporal Features
    "package_age_days",
    "release_count",
    "release_frequency_per_month",
    "days_since_last_release",
    "is_placeholder_version",
    # Authenticity Features
    "has_valid_homepage",
    "has_github_repo",
    "github_stars_log",
    "github_forks_log",
    "github_open_issues_log",
    "has_author_or_maintainer",
    "has_license",
    "summary_length",
    "description_length_log",
    "classifier_count",
    "has_wheel_or_sdist_files",
    # Morphological Features
    "name_length",
    "char_entropy",
    "separator_count",
    "digit_ratio",
    "is_in_top_pypi",
    "min_levenshtein_top_pypi",
]

GITHUB_REPO_RE = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)
PLACEHOLDER_VER_RE = re.compile(r"^0\.0\.[0-2](?:[^0-9].*)?$")

_TOP_PYPI_CACHE: Optional[List[str]] = None
_TOP_PYPI_SET: Optional[Set[str]] = None


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def load_top_pypi_packages() -> Tuple[List[str], Set[str]]:
    global _TOP_PYPI_CACHE, _TOP_PYPI_SET
    if _TOP_PYPI_CACHE is None:
        raw_lines = TOP_PYPI_FILE.read_text(encoding="utf-8").splitlines()
        normalized = sorted({normalize_pypi_name(line) for line in raw_lines if line.strip() and not line.strip().startswith("#")})
        _TOP_PYPI_CACHE = normalized
        _TOP_PYPI_SET = set(normalized)
    return _TOP_PYPI_CACHE, _TOP_PYPI_SET  # type: ignore[return-value]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def levenshtein_distance(a: str, b: str, max_dist: int = 8) -> int:
    """Fast banded Levenshtein distance with early exit when difference exceeds max_dist."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la == 0:
        return lb
    if lb == 0:
        return la
    if la > lb:
        a, b = b, a
        la, lb = lb, la

    prev = list(range(la + 1))
    for j in range(1, lb + 1):
        curr = [j] + [0] * la
        row_min = j
        bj = b[j - 1]
        for i in range(1, la + 1):
            cost = 0 if a[i - 1] == bj else 1
            val = min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost)
            curr[i] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[la]


def min_levenshtein_to_top(pkg_name: str) -> Tuple[int, int]:
    """Returns (is_in_top_pypi, min_levenshtein_against_other_top_packages)."""
    norm = normalize_pypi_name(pkg_name)
    top_list, top_set = load_top_pypi_packages()
    is_top = 1 if norm in top_set else 0

    best = 9
    for candidate in top_list:
        if candidate == norm:
            continue
        d = levenshtein_distance(norm, candidate, max_dist=best - 1)
        if d < best:
            best = d
            if best == 1:
                break
    return is_top, best


def extract_github_slug(info: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    project_urls = info.get("project_urls") or {}
    candidates = [
        info.get("home_page"),
        info.get("project_url"),
        info.get("package_url"),
        *project_urls.values(),
    ]
    for raw in candidates:
        if not raw or not isinstance(raw, str):
            continue
        m = GITHUB_REPO_RE.search(raw)
        if m:
            owner = m.group(1)
            repo = m.group(2).removesuffix(".git")
            if owner.lower() not in {"sponsors", "features", "topics"}:
                return owner, repo
    return None


def _parse_iso_dt(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def extract_features_from_pypi(
    package_name: str,
    pypi_json: Dict[str, Any],
    github_metrics: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, float]:
    """Extracts the complete numeric feature dictionary for Layer 3 Random Forest."""
    now_dt = now or datetime.now(timezone.utc)
    info = pypi_json.get("info") or {}
    releases = pypi_json.get("releases") or {}
    urls = pypi_json.get("urls") or []

    # --- Temporal features ---
    upload_times: List[datetime] = []
    non_empty_releases = 0
    for files in releases.values():
        if isinstance(files, list) and len(files) > 0:
            non_empty_releases += 1
            for f in files:
                dt = _parse_iso_dt(f.get("upload_time_iso_8601") or f.get("upload_time") or "")
                if dt:
                    upload_times.append(dt)

    if not upload_times and isinstance(urls, list):
        for f in urls:
            dt = _parse_iso_dt(f.get("upload_time_iso_8601") or f.get("upload_time") or "")
            if dt:
                upload_times.append(dt)

    if upload_times:
        earliest = min(upload_times)
        latest = max(upload_times)
        age_days = max(0.0, (now_dt - earliest).total_seconds() / 86400.0)
        days_since_last = max(0.0, (now_dt - latest).total_seconds() / 86400.0)
    else:
        age_days = 0.0
        days_since_last = 0.0

    release_count = float(max(non_empty_releases, len(releases)))
    age_months = max(age_days / 30.0, 1.0)
    release_freq = release_count / age_months

    version_str = str(info.get("version") or "").strip()
    is_placeholder = 1.0 if PLACEHOLDER_VER_RE.match(version_str) else 0.0

    # --- Authenticity features ---
    project_urls = info.get("project_urls") or {}
    all_urls = [info.get("home_page"), *project_urls.values()]
    has_valid_homepage = 1.0 if any(
        isinstance(u, str) and u.strip().startswith(("http://", "https://")) and "example.com" not in u.lower()
        for u in all_urls
    ) else 0.0

    gh_slug = extract_github_slug(info)
    has_github = 1.0 if gh_slug is not None else 0.0

    gh_stars = float((github_metrics or {}).get("stargazers_count", 0) or 0)
    gh_forks = float((github_metrics or {}).get("forks_count", 0) or 0)
    gh_issues = float((github_metrics or {}).get("open_issues_count", 0) or 0)

    has_author = 1.0 if (str(info.get("author") or "").strip() or str(info.get("maintainer") or "").strip()) else 0.0
    lic = str(info.get("license") or "").strip().lower()
    classifiers = info.get("classifiers") or []
    has_license = 1.0 if (
        (lic and lic not in {"unknown", "none", "n/a"})
        or any("license ::" in str(c).lower() for c in classifiers)
    ) else 0.0

    summary = str(info.get("summary") or "").strip()
    if summary.upper() == "UNKNOWN":
        summary = ""
    description = str(info.get("description") or "").strip()
    if description.upper() == "UNKNOWN":
        description = ""

    has_files = 1.0 if (len(urls) > 0 or non_empty_releases > 0) else 0.0

    # --- Morphological features ---
    canonical_name = str(info.get("name") or package_name).strip()
    norm_name = normalize_pypi_name(canonical_name)
    name_len = float(len(norm_name))
    entropy = shannon_entropy(norm_name)
    sep_count = float(canonical_name.count("-") + canonical_name.count("_") + canonical_name.count("."))
    digit_ratio = float(sum(ch.isdigit() for ch in norm_name)) / max(name_len, 1.0)
    is_top, min_lev = min_levenshtein_to_top(norm_name)

    return {
        "package_age_days": round(age_days, 2),
        "release_count": release_count,
        "release_frequency_per_month": round(release_freq, 4),
        "days_since_last_release": round(days_since_last, 2),
        "is_placeholder_version": is_placeholder,
        "has_valid_homepage": has_valid_homepage,
        "has_github_repo": has_github,
        "github_stars_log": round(math.log1p(max(0.0, gh_stars)), 4),
        "github_forks_log": round(math.log1p(max(0.0, gh_forks)), 4),
        "github_open_issues_log": round(math.log1p(max(0.0, gh_issues)), 4),
        "has_author_or_maintainer": has_author,
        "has_license": has_license,
        "summary_length": float(len(summary)),
        "description_length_log": round(math.log1p(len(description)), 4),
        "classifier_count": float(len(classifiers)),
        "has_wheel_or_sdist_files": has_files,
        "name_length": name_len,
        "char_entropy": round(entropy, 4),
        "separator_count": sep_count,
        "digit_ratio": round(digit_ratio, 4),
        "is_in_top_pypi": float(is_top),
        "min_levenshtein_top_pypi": float(min_lev),
    }


def feature_dict_to_vector(feat: Dict[str, float]) -> List[float]:
    return [float(feat.get(name, 0.0)) for name in FEATURE_NAMES]
