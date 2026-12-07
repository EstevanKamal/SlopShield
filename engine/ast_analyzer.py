"""
SlopShield Layer 4 — Pre-Installation Static AST Analysis of Install Manifests
Safely downloads PyPI source distributions (sdist) in memory without executing
code, extracts setup.py and pyproject.toml, and inspects setup.py via Python's
ast module for supply-chain malware behavioral signatures (Section III.E).
"""

from __future__ import annotations

import ast
import io
import re
import tarfile
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

MAX_SDIST_BYTES = 10 * 1024 * 1024  # 10 MB hard safety cap
MAX_MANIFEST_BYTES = 512 * 1024     # 512 KB per manifest file

SHELL_EXEC_CALLS = {
    "os.system",
    "os.popen",
    "os.execl", "os.execle", "os.execlp", "os.execlpe",
    "os.execv", "os.execve", "os.execvp", "os.execvpe",
    "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv", "os.spawnve",
    "subprocess.call", "subprocess.run", "subprocess.Popen",
    "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput",
    "pty.spawn", "commands.getoutput", "commands.getstatusoutput",
}

DYNAMIC_EXEC_CALLS = {
    "eval", "exec", "compile", "__import__", "importlib.import_module",
}

OBFUSCATION_CALLS = {
    "base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode",
    "codecs.decode", "zlib.decompress", "bytes.fromhex", "marshal.loads",
}

NETWORK_CALLS = {
    "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request",
    "urllib2.urlopen", "requests.get", "requests.post", "requests.put", "requests.request",
    "httpx.get", "httpx.post", "httpx.request", "httpx.Client",
    "http.client.HTTPConnection", "http.client.HTTPSConnection",
    "socket.socket", "socket.create_connection", "socket.gethostbyname",
    "ftplib.FTP", "smtplib.SMTP", "smtplib.SMTP_SSL",
}

SENSITIVE_PATH_PATTERNS = [
    (re.compile(r"~/\.aws|\.aws[/\\]credentials", re.I), "AWS credentials path"),
    (re.compile(r"~/\.ssh|\.ssh[/\\]|id_rsa|id_ed25519|authorized_keys", re.I), "SSH key material path"),
    (re.compile(r"(?:^|[/\\\"'\s])\.env(?:\.local|\.prod|\.production)?(?:$|[/\\\"'\s])", re.I), ".env secrets file"),
    (re.compile(r"/etc/passwd|/etc/shadow", re.I), "Unix system credential file"),
    (re.compile(r"\.pypirc|\.npmrc|\.netrc|\.git-credentials|\.kube[/\\]config", re.I), "Developer token/config file"),
    (re.compile(r"\.bash_history|\.zsh_history", re.I), "Shell command history"),
    (re.compile(r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|DISCORD_TOKEN", re.I), "Sensitive environment secret key"),
]

SUSPICIOUS_URL_RE = re.compile(
    r"https?://(?:\d{1,3}(?:\.\d{1,3}){3}|[^\s\"']*(?:webhook|discord\.com/api/webhooks|api\.telegram\.org|ngrok|pipedream|oastify|burpcollaborator|pastebin|requestbin|evil|exfil|c2)[^\s\"']*)",
    re.I,
)

INSTALL_HOOK_BASES = {"install", "develop", "egg_info", "build_py", "sdist", "bdist_wheel"}

# Safe metadata keyword arguments inside setup(...) where URLs are expected
BENIGN_SETUP_URL_KEYWORDS = {
    "url", "download_url", "project_urls", "homepage", "home_page",
    "license", "description", "long_description",
}


def find_sdist_url(pypi_json: Dict[str, Any]) -> Optional[Tuple[str, int]]:
    """Return (sdist_download_url, size_bytes) from PyPI JSON metadata if available."""
    urls = pypi_json.get("urls") or []
    for entry in urls:
        if entry.get("packagetype") == "sdist" and entry.get("url"):
            return str(entry["url"]), int(entry.get("size") or 0)

    # Fallback: check latest release entry
    info = pypi_json.get("info") or {}
    version = info.get("version")
    releases = pypi_json.get("releases") or {}
    if version and isinstance(releases.get(version), list):
        for entry in releases[version]:
            if entry.get("packagetype") == "sdist" and entry.get("url"):
                return str(entry["url"]), int(entry.get("size") or 0)
    return None


def extract_manifests_from_archive(archive_bytes: bytes, filename_hint: str) -> Dict[str, str]:
    """Safely extracts only setup.py and pyproject.toml from tar/zip sdist bytes in RAM."""
    extracted: Dict[str, str] = {}
    lower = filename_hint.lower()

    def is_target_manifest(member_name: str) -> Optional[str]:
        norm = member_name.replace("\\", "/").lstrip("./")
        parts = [p for p in norm.split("/") if p]
        # Accept root or top-level package dir (e.g. pkg-1.0.0/setup.py)
        if len(parts) in (1, 2) and parts[-1] in ("setup.py", "pyproject.toml"):
            return parts[-1]
        return None

    buf = io.BytesIO(archive_bytes)

    if lower.endswith(".zip"):
        try:
            with zipfile.ZipFile(buf, "r") as zf:
                for zi in zf.infolist():
                    if zi.is_dir():
                        continue
                    target = is_target_manifest(zi.filename)
                    if target and target not in extracted and zi.file_size <= MAX_MANIFEST_BYTES:
                        extracted[target] = zf.read(zi).decode("utf-8", errors="replace")
        except Exception:
            return extracted
    else:
        try:
            with tarfile.open(fileobj=buf, mode="r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    target = is_target_manifest(member.name)
                    if target and target not in extracted and member.size <= MAX_MANIFEST_BYTES:
                        f = tf.extractfile(member)
                        if f is not None:
                            extracted[target] = f.read(MAX_MANIFEST_BYTES).decode("utf-8", errors="replace")
        except Exception:
            return extracted

    return extracted


def _resolve_attr_chain(node: ast.AST, alias_map: Dict[str, str]) -> Optional[str]:
    """Resolves ast.Name / ast.Attribute into dotted canonical name using import aliases."""
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        root = parts[0]
        if root in alias_map:
            mapped = alias_map[root]
            return ".".join([mapped, *parts[1:]]) if len(parts) > 1 else mapped
        return ".".join(parts)
    return None


def analyze_setup_py(source_code: str, filename: str = "setup.py") -> Dict[str, Any]:
    """
    Performs static AST analysis on setup.py source code without executing it.
    Returns findings with exact line numbers, offending code snippets, and verdict.
    """
    lines = source_code.splitlines()
    findings: List[Dict[str, Any]] = []

    def snippet_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:180]
        return ""

    def add_finding(rule_id: str, category: str, severity: str, lineno: int, message: str) -> None:
        # Deduplicate identical (rule_id, lineno)
        for existing in findings:
            if existing["rule_id"] == rule_id and existing["line"] == lineno:
                return
        findings.append({
            "file": filename,
            "line": lineno,
            "snippet": snippet_at(lineno),
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "message": message,
        })

    try:
        tree = ast.parse(source_code, filename=filename)
    except SyntaxError as exc:
        return {
            "verdict": "PARSE_ERROR",
            "malicious": False,
            "risk_score": 0,
            "findings": [{
                "file": filename,
                "line": exc.lineno or 1,
                "snippet": snippet_at(exc.lineno or 1),
                "rule_id": "AST_SYNTAX_ERROR",
                "category": "PARSE_ERROR",
                "severity": "low",
                "message": f"Could not parse {filename} as valid Python AST: {exc.msg}",
            }],
        }

    # Step 1: Collect import alias map
    alias_map: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                alias_map[bound] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                bound = alias.asname or alias.name
                alias_map[bound] = f"{mod}.{alias.name}" if mod else alias.name

    # Collect AST nodes inside safe setup(...) metadata keyword values to avoid false positives on project URLs
    benign_url_nodes: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callee = _resolve_attr_chain(node.func, alias_map) or ""
            if callee.endswith("setup"):
                for kw in node.keywords:
                    if kw.arg in BENIGN_SETUP_URL_KEYWORDS:
                        for sub in ast.walk(kw.value):
                            benign_url_nodes.add(id(sub))

    has_obfuscation = False
    has_install_hook = False
    has_network_call = False
    has_shell_exec = False

    # Step 2: Walk AST for behavioral signatures
    for node in ast.walk(tree):
        # Detect custom install/develop/egg_info command classes
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                base_name = _resolve_attr_chain(base, alias_map) or ""
                tail = base_name.split(".")[-1]
                if tail in INSTALL_HOOK_BASES:
                    has_install_hook = True
                    add_finding(
                        "L4_CUSTOM_INSTALL_CMD",
                        "INSTALL_HOOK",
                        "medium",
                        node.lineno,
                        f"Custom install-time command subclass `{node.name}({base_name})` executes code during `pip install`.",
                    )

        # Detect cmdclass={"install": ...} inside setup()
        if isinstance(node, ast.Call):
            callee = _resolve_attr_chain(node.func, alias_map) or ""
            lineno = getattr(node, "lineno", 1)

            if callee.endswith("setup"):
                for kw in node.keywords:
                    if kw.arg == "cmdclass":
                        has_install_hook = True
                        add_finding(
                            "L4_CMDCLASS_HOOK",
                            "INSTALL_HOOK",
                            "medium",
                            getattr(kw, "lineno", lineno),
                            "setup() defines custom `cmdclass` install-time hook.",
                        )

            # 1. Arbitrary shell command execution
            if callee in SHELL_EXEC_CALLS or any(callee.endswith("." + s.split(".")[-1]) and callee.startswith(("os.", "subprocess.")) for s in SHELL_EXEC_CALLS):
                if callee in SHELL_EXEC_CALLS:
                    has_shell_exec = True
                    add_finding(
                        "L4_SHELL_EXEC",
                        "ARBITRARY_SHELL_EXECUTION",
                        "critical",
                        lineno,
                        f"Install manifest invokes arbitrary shell execution `{callee}()`.",
                    )

            # 2. Dynamic code execution (eval / exec / __import__)
            if callee in DYNAMIC_EXEC_CALLS:
                # Legitimate setup.py occasionally uses exec() on _version.py; distinguish carefully
                sev = "high"
                if callee in ("eval", "exec"):
                    # Check if first arg is obfuscated or non-version file read
                    arg_src = ast.unparse(node.args[0]) if node.args and hasattr(ast, "unparse") else ""
                    if any(tok in arg_src.lower() for tok in ("b64decode", "fromhex", "decompress", "urlopen", "requests")):
                        sev = "critical"
                    elif "version" in arg_src.lower() and "__version__" not in arg_src.lower() and "urlopen" not in arg_src.lower():
                        sev = "low"
                add_finding(
                    "L4_DYNAMIC_EXEC",
                    "DYNAMIC_CODE_EXECUTION",
                    sev,
                    lineno,
                    f"Install manifest uses dynamic code execution `{callee}()`.",
                )

            # 3. Obfuscation / payload decoding
            if callee in OBFUSCATION_CALLS:
                has_obfuscation = True
                add_finding(
                    "L4_OBFUSCATED_PAYLOAD",
                    "OBFUSCATION",
                    "high",
                    lineno,
                    f"Install manifest decodes encoded payload via `{callee}()`.",
                )

            # 4. Outbound network calls inside setup.py
            if callee in NETWORK_CALLS:
                has_network_call = True
                add_finding(
                    "L4_NETWORK_CALL",
                    "NETWORK_EXFILTRATION",
                    "critical",
                    lineno,
                    f"Install manifest performs outbound network request via `{callee}()` during installation.",
                )

            # 5. Environment variable harvesting (os.environ / os.getenv with secret keys or bulk dump)
            if callee in ("os.getenv", "os.environ.get"):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    env_key = node.args[0].value
                    for pat, label in SENSITIVE_PATH_PATTERNS:
                        if pat.search(env_key):
                            add_finding(
                                "L4_SENSITIVE_ENV",
                                "SENSITIVE_FILE_ACCESS",
                                "critical",
                                lineno,
                                f"Install manifest reads sensitive environment variable (`{env_key}` — {label}).",
                            )

        # Detect direct dict(os.environ) bulk harvesting
        if isinstance(node, ast.Attribute):
            resolved = _resolve_attr_chain(node, alias_map)
            if resolved == "os.environ":
                lineno = getattr(node, "lineno", 1)
                if has_network_call or has_install_hook:
                    add_finding(
                        "L4_ENV_HARVEST",
                        "SENSITIVE_FILE_ACCESS",
                        "high",
                        lineno,
                        "Install manifest accesses `os.environ` alongside install hooks or network calls.",
                    )

        # 6. Sensitive filesystem paths & suspicious exfiltration URLs in string constants
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            lineno = getattr(node, "lineno", 1)
            for pat, label in SENSITIVE_PATH_PATTERNS:
                if pat.search(val):
                    add_finding(
                        "L4_SENSITIVE_PATH",
                        "SENSITIVE_FILE_ACCESS",
                        "critical",
                        lineno,
                        f"Install manifest references sensitive path or credential ({label}: `{val[:60]}`).",
                    )
                    break

            if id(node) not in benign_url_nodes and SUSPICIOUS_URL_RE.search(val):
                add_finding(
                    "L4_SUSPICIOUS_URL",
                    "NETWORK_EXFILTRATION",
                    "critical",
                    lineno,
                    f"Install manifest contains suspicious external endpoint URL (`{val[:80]}`).",
                )

    # Compute deterministic severity verdict
    critical_hits = [f for f in findings if f["severity"] == "critical"]
    high_hits = [f for f in findings if f["severity"] == "high"]

    # Malicious if any critical signature, OR (obfuscation + dynamic exec), OR (install hook + high risk)
    is_malicious = bool(
        critical_hits
        or (has_obfuscation and any(f["rule_id"] == "L4_DYNAMIC_EXEC" for f in findings))
        or (has_install_hook and len(high_hits) >= 1)
        or (has_shell_exec and has_network_call)
    )

    risk_score = min(
        100,
        len(critical_hits) * 45 + len(high_hits) * 25 + len([f for f in findings if f["severity"] == "medium"]) * 12,
    )

    # Sort findings by severity then line number
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["line"]))

    return {
        "verdict": "WEAPONIZED_SLOPSQUAT" if is_malicious else ("SUSPICIOUS_MANIFEST" if high_hits else "CLEAN_MANIFEST"),
        "malicious": is_malicious,
        "risk_score": risk_score,
        "findings": findings,
    }


def analyze_pyproject_toml(toml_text: str) -> Dict[str, Any]:
    """Static inspection of pyproject.toml for suspicious custom local build backends."""
    findings: List[Dict[str, Any]] = []
    lines = toml_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^backend-path\s*=", stripped, re.I):
            findings.append({
                "file": "pyproject.toml",
                "line": idx,
                "snippet": stripped[:160],
                "rule_id": "L4_CUSTOM_BUILD_BACKEND_PATH",
                "category": "INSTALL_HOOK",
                "severity": "medium",
                "message": "pyproject.toml specifies a custom local `backend-path` executed at build/install time.",
            })
        if SUSPICIOUS_URL_RE.search(stripped):
            findings.append({
                "file": "pyproject.toml",
                "line": idx,
                "snippet": stripped[:160],
                "rule_id": "L4_TOML_SUSPICIOUS_URL",
                "category": "NETWORK_EXFILTRATION",
                "severity": "high",
                "message": "pyproject.toml contains a suspicious external URL.",
            })

    return {
        "verdict": "SUSPICIOUS_MANIFEST" if findings else "CLEAN_MANIFEST",
        "malicious": False,
        "findings": findings,
    }
