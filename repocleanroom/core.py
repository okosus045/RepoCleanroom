from __future__ import annotations

import os
import re
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

MAX_ENTRIES = 50_000
MAX_FILE = 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FINDINGS = 10_000
MAX_DEPTH = 64

HISTORY_DIRS = {".git", ".hg", ".svn"}
SECRET_DIRS = {".ssh", ".gnupg", ".aws", ".azure", ".kube", ".password-store", ".docker", "secrets", "credentials"}
DEPENDENCY_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".gradle", ".cache", ".tox", ".nox"}
SECRET_NAMES = {".env", ".npmrc", ".pypirc", ".netrc", "_netrc", ".envrc", ".htpasswd",
                "credentials.json", "secrets.json", "token.json", "tokens.json", "service-account.json",
                "kubeconfig", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "access_token", "private_key"}
SECRET_EXT = {".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks", ".keystore"}
ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
TEXT_EXT = {
    ".txt", ".md", ".rst", ".adoc", ".json", ".jsonc", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
    ".toml", ".properties", ".gradle", ".kts", ".cmake", ".iml", ".csproj", ".vcxproj", ".sln", ".props", ".targets",
    ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java",
    ".kt", ".c", ".h", ".cpp", ".hpp", ".go", ".rs", ".rb", ".php", ".cs", ".sql", ".html", ".htm", ".css",
    ".lua", ".gd", ".godot", ".tscn", ".tres", ".csv", ".log", ".lock", ".dockerfile", ".tf", ".tfvars", ".nix",
    ".sample", ".template", ".example",
}
TEXT_NAMES = {"dockerfile", "makefile", "cmakelists.txt", ".gitignore", ".gitattributes", ".gitmodules", ".editorconfig",
              "license", "readme", "gemfile", "rakefile", "procfile", "requirements.txt"}

KEY_TOKENS = {"password", "passwd", "pwd", "passphrase", "secret", "token", "authorization", "credential",
              "credentials", "apikey", "accesskey", "privatekey", "cookie", "jwt", "dsn", "bearer",
              "пароль", "секрет", "токен", "ключ"}
KEY_COMPOUND = {"apikey", "apitoken", "accesstoken", "refreshtoken", "clientsecret", "privatekey", "sshkey",
                "accesskeyid", "secretaccesskey", "authkey", "authtoken", "signingkey", "encryptionkey",
                "connectionstring", "databaseurl", "redisurl", "discordtoken", "bottoken", "webhooksecret"}

PATTERNS = [
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN [A-Z0-9 ]{0,70}PRIVATE KEY-----")),
    ("GITHUB_TOKEN_LIKE", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,255}")),
    ("GITLAB_TOKEN_LIKE", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,255}")),
    ("SLACK_TOKEN_LIKE", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{12,255}")),
    ("API_TOKEN_PREFIX", re.compile(r"(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct|live|test)[_-])?[A-Za-z0-9_-]{16,255}")),
    ("STRIPE_KEY_LIKE", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,255}")),
    ("AWS_ACCESS_KEY_LIKE", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("JWT_LIKE", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,512}\.[A-Za-z0-9_-]{5,2048}\.[A-Za-z0-9_-]{3,2048}")),
    ("AUTH_HEADER_LIKE", re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_.=-]{12,512}", re.I)),
    ("CREDENTIAL_URL_LIKE", re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{0,20}://[^/\s?#@:]{1,256}:[^/\s?#@]{1,512}@")),
    ("DISCORD_TOKEN_LIKE", re.compile(r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_-]{23,30}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{26,64}|mfa\.[A-Za-z0-9_-]{40,128})(?![A-Za-z0-9_.-])")),
]
EMAIL = re.compile(r"(?<![\w.%+\-])([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24})(?![\w.-])")
HOME_PATH = re.compile(r"(?i)(?:\b[A-Z]:[\\/]{1,3}Users[\\/]{1,3}[^\\/\s\"'<>|]{1,100}|(?<![:\w/])/(?:home|Users)/[^/\s\"'<>]{1,100}|(?<![:\w/])/root/)")
WINDOWS_ABS = re.compile(r"(?i)(?<![A-Za-z0-9_])\b[A-Z]:[\\/]{1,3}[^\\/\s\"'<>|]{1,80}")
POSIX_ABS = re.compile(r"(?<![:\w/])/(?:opt|var|etc|tmp|mnt|srv|usr|workspace)/[^/\s\"'<>]{1,100}")
ASSIGN = re.compile(r"""(?<![\w.\-/])["']?([A-Za-zА-Яа-яЁё0-9_.-]{1,128})["']?\s*[:=]\s*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s,;}#]{1,256}))""")

@dataclass(frozen=True)
class Finding:
    file: str
    line: int | None
    category: str

@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    categories: dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    visited: int = 0
    scanned_files: int = 0
    scanned_bytes: int = 0
    skipped_history: int = 0
    skipped_sensitive: int = 0
    skipped_dependencies: int = 0
    skipped_unsupported: int = 0
    skipped_large: int = 0
    skipped_links: int = 0
    skipped_unreadable: int = 0
    truncated: bool = False
    findings_truncated: bool = False
    cancelled: bool = False
    notes: list[str] = field(default_factory=lambda: [
        "Working-tree preflight only. Git history, version control metadata, archives and binaries are not inspected.",
        "Sensitive filename/directory findings are metadata-only; their contents are deliberately not opened.",
        "Results are heuristic review signals, not proof of secret exposure or a clean/publication-ready repository.",
        "Findings contain relative paths, line numbers and categories only; matching scalar values or source snippets are never included.",
        "Review relative paths too: unusual names can reveal personal information despite masking recognized markers.",
    ])

    def as_dict(self):
        return asdict(self)


def secret_key(key: str):
    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    tokens = re.findall(r"[^\W_]+", camel.casefold())
    compact = "".join(tokens)
    return bool(set(tokens) & KEY_TOKENS) or compact in KEY_COMPOUND or any(compact.endswith(x) for x in KEY_COMPOUND if len(x) >= 6)


def sensitive_filename(name, parent=()):
    lower = name.casefold()
    if lower in ENV_TEMPLATES:
        return False
    if lower.startswith(".env.") or lower in SECRET_NAMES or Path(lower).suffix in SECRET_EXT:
        return True
    if lower.startswith("id_") and not lower.endswith(".pub"):
        return True
    return False


def is_placeholder(value):
    stripped = value.strip()
    lower = stripped.casefold().strip("<>\"'")
    if not lower or lower in {"none", "null", "false", "true", "undefined", "nil", "redacted", "example", "dummy",
                               "test", "changeme", "change-me", "your-token", "secret", "password", "xxx", "xxxxx"}:
        return True
    if re.fullmatch(r"[xX*_-]{3,}", stripped):
        return True
    if re.match(r"^(?:paste|replace|insert|your|example|dummy|placeholder)(?:[_\- :]|$)", lower):
        return True
    if stripped.startswith(("$", "{{", "<", "process.env.", "os.getenv(", "os.environ", "getenv(", "ENV[", "env.")):
        return True
    return False


def detected_email(text):
    for match in EMAIL.finditer(text):
        domain = match.group(2).casefold().rstrip(".")
        if domain in {"example.com", "example.org", "example.net", "localhost"} or domain == "users.noreply.github.com":
            continue
        return True
    return False


def line_categories(text: str, config_file=False):
    found = {name for name, pattern in PATTERNS if pattern.search(text)}
    if detected_email(text):
        found.add("EMAIL_ADDRESS")
    if HOME_PATH.search(text):
        found.add("USER_HOME_PATH")
    elif WINDOWS_ABS.search(text) or POSIX_ABS.search(text):
        found.add("ABSOLUTE_LOCAL_PATH")
    for match in ASSIGN.finditer(text):
        key = match.group(1)
        if not secret_key(key):
            continue
        quoted = match.group(2) is not None or match.group(3) is not None
        value = next((v for v in match.groups()[1:] if v is not None), "")
        if is_placeholder(value):
            continue
        # Quoted values/config assignment literals are review signals. In source,
        # ignore plain unquoted identifier expressions unless they resemble tokens.
        if quoted or config_file or (len(value) >= 12 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value)):
            found.add("SECRET_LIKE_ASSIGNMENT")
    return found


def safe_component(component):
    # Avoid echoing obvious credentials/emails in a filename itself.
    if EMAIL.search(component) or any(pattern.search(component) for _, pattern in PATTERNS) or HOME_PATH.search(component) or 'SECRET_LIKE_ASSIGNMENT' in line_categories(component, config_file=True):
        return "<redacted-name>"
    # Generic high-entropy-ish long filename stem: mask conservatively.
    if re.fullmatch(r"[A-Za-z0-9_-]{32,}(?:\.[A-Za-z0-9]{1,8})?", component) and re.search(r"\d", component):
        return "<redacted-name>"
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in component)


def safe_path(parts):
    value = "/".join(safe_component(part) for part in parts) or "."
    if len(value) > 2048:
        return value[:1000] + "/<path clipped>/" + value[-1000:]
    return value


def text_file(name):
    lower = name.casefold()
    return lower in TEXT_NAMES or Path(lower).suffix in TEXT_EXT or lower in ENV_TEMPLATES


def text_decode(data):
    try:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16")
        if b"\x00" in data:
            return None
        return data.decode("utf-8-sig")
    except UnicodeError:
        return None


def read_bounded(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb") as stream:
            fd = None
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("Not a regular file.")
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise OSError("File changed during scan.")
            return raw
    finally:
        if fd is not None:
            os.close(fd)


def scan(root: Path, *, max_entries=MAX_ENTRIES, max_file=MAX_FILE, max_total=MAX_TOTAL,
         max_findings=MAX_FINDINGS, cancelled: Callable[[], bool] | None = None,
         progress: Callable[[int], None] | None = None):
    if not 1 <= max_entries <= 300000 or not 1 <= max_file <= 4*MAX_FILE or not 1 <= max_total <= 256*MAX_FILE or not 1 <= max_findings <= 50000:
        raise ValueError("Scan bounds outside supported range.")
    if str(root).startswith(("\\\\", "//")):
        raise ValueError("Select a local working tree, not a network/UNC path.")
    root = root.absolute()
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Select a real local folder, not a link/reparse point.")
    if root.parent == root or any(part.casefold() in HISTORY_DIRS | SECRET_DIRS for part in root.parts):
        raise ValueError("Choose a working-tree folder outside repository history and sensitive metadata directories.")
    report = Report()
    stack = [(root, ())]

    def finding(parts, line, category):
        report.total_findings += 1
        report.categories[category] = report.categories.get(category, 0) + 1
        if len(report.findings) < max_findings:
            report.findings.append(Finding(safe_path(parts), line, category))
        else:
            report.findings_truncated = True

    while stack and not (report.truncated or report.cancelled):
        current, parent = stack.pop()
        if cancelled and cancelled():
            report.cancelled = True
            break
        try:
            current_info = current.lstat()
            if not stat.S_ISDIR(current_info.st_mode) or getattr(current_info, "st_file_attributes", 0) & 0x400:
                report.skipped_links += 1
                finding(parent, None, "LINK_EXCLUDED")
                continue
            with os.scandir(current) as entries:
                for entry in entries:
                    if cancelled and cancelled():
                        report.cancelled = True
                        break
                    if report.visited >= max_entries:
                        report.truncated = True
                        break
                    report.visited += 1
                    if progress and report.visited % 100 == 0:
                        progress(report.visited)
                    name = entry.name
                    lower = name.casefold()
                    parts = parent + (name,)
                    path = Path(entry.path)
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                            report.skipped_links += 1
                            finding(parts, None, "LINK_EXCLUDED")
                            continue
                        if safe_component(name) == "<redacted-name>":
                            finding(parts, None, "SENSITIVE_NAME_REDACTED")
                            report.skipped_sensitive += 1
                            continue
                        if lower in HISTORY_DIRS:
                            report.skipped_history += 1
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if lower in SECRET_DIRS:
                                report.skipped_sensitive += 1
                                finding(parts, None, "SENSITIVE_DIRECTORY_NAME")
                            elif lower in DEPENDENCY_DIRS:
                                report.skipped_dependencies += 1
                            elif len(parts) >= MAX_DEPTH:
                                report.skipped_unreadable += 1
                                finding(parts, None, "DEPTH_EXCLUDED")
                            else:
                                stack.append((path, parts))
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            report.skipped_unsupported += 1
                            continue
                        if sensitive_filename(name, parent):
                            report.skipped_sensitive += 1
                            finding(parts, None, "SENSITIVE_FILENAME")
                            continue
                        if not text_file(name):
                            report.skipped_unsupported += 1
                            continue
                        if info.st_size > max_file:
                            report.skipped_large += 1
                            continue
                        if info.st_size > max_total - report.scanned_bytes:
                            report.truncated = True
                            break
                        data = read_bounded(path, min(max_file, max_total - report.scanned_bytes))
                        report.scanned_bytes += len(data)
                        if len(data) > max_file or report.scanned_bytes > max_total:
                            report.skipped_large += 1
                            if report.scanned_bytes > max_total:
                                report.truncated = True
                                break
                            continue
                        content = text_decode(data)
                        if content is None:
                            report.skipped_unsupported += 1
                            continue
                        report.scanned_files += 1
                        config = Path(lower).suffix in {".json", ".jsonc", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
                                                       ".properties", ".tfvars"} or lower in ENV_TEMPLATES
                        for number, line in enumerate(content.splitlines(), 1):
                            if cancelled and cancelled():
                                report.cancelled = True
                                break
                            for category in sorted(line_categories(line, config)):
                                finding(parts, number, category)
                        if report.cancelled:
                            break
                    except (OSError, ValueError):
                        report.skipped_unreadable += 1
        except OSError:
            report.skipped_unreadable += 1
    report.findings.sort(key=lambda f: (f.file.casefold(), f.line or 0, f.category))
    return report


def format_report(report):
    lines = [f"Working-tree review · {report.scanned_files:,} text files · {report.scanned_bytes:,} bytes",
             f"Findings: {report.total_findings:,} · Entries: {report.visited:,}",
             f"Excluded history {report.skipped_history}; sensitive {report.skipped_sensitive}; dependencies {report.skipped_dependencies}; links {report.skipped_links}; unsupported {report.skipped_unsupported}; large {report.skipped_large}; unreadable {report.skipped_unreadable}."]
    for row in report.findings:
        lines.append(f"{row.file}:{row.line if row.line is not None else 'metadata'}  [{row.category}]")
    if report.truncated or report.cancelled or report.findings_truncated:
        lines.append("WARNING: partial inventory or clipped findings.")
    lines.extend("Note: " + note for note in report.notes)
    return "\n".join(lines)
