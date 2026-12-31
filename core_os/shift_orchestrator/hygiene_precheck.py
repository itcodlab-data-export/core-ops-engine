"""Checks before a merge shift or a public export: secrets, identity, .gitignore traps, test proof.

git ls-files -z | python -m core_os.shift_orchestrator.hygiene_precheck [FORBIDDEN_TERM ...]
Findings name the file and line, never the value. It reads current files only: anything in older commits stays
visible in a repo made public with its history.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterable, Mapping, Sequence

SECRETS = {
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{40,}"),
    "cloud access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[\w-]{35}"),
    "API key": re.compile(r"\bsk-(?:live|proj|ant)-[\w-]{20,}|\bxox[abpr]-[\w-]{20,}"),
    "database URL with password": re.compile(r"\b(?:postgres(?:ql)?|mysql|redis)://[^\s:/@]*:[^\s@{$]{6,}@"
                                              r"(?!127\.0\.0\.1|localhost|[\w.-]*\.(?:example|test|invalid)\b)"),
    "hard-coded key value": re.compile(r"(?i)\b(?:\w*MASTER_KEY\w*|\w+_SECRET(?:_\w+)?|\w+_TOKEN)\s*[=:]\s*['\"]?"
                                       r"(?!test-)(?=[\w+/-]*\d)[A-Za-z0-9+/_-]{24,}={0,2}(?![\w(.])"),
}
EMAIL = re.compile(r"(?<![\\\w.+-])[\w.+-]+@([\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,})\b")
SAFE_DOMAIN = re.compile(r"(?:.*\.)?(?:example\.(?:com|org|net)|example|test|invalid|localhost)", re.I)
SECRET_FILES = (".env", ".env.*", ".dev.vars", "*.pem", "*.key", "*.p12", "credentials*.json", "service-account*.json",
                "*.csv", "*.xlsx", "*.sqlite", "*.db", "*.bundle")
BINARY = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2")


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    code: str
    message: str


@dataclass(frozen=True)
class TestProof:
    __test__ = False  # not a pytest class
    commit_sha: str
    passed: int
    failed: int
    skipped: int
    xfailed: int


def scan_file(path: str, data: bytes, forbidden: Sequence[str] = ()) -> list[Finding]:
    name = path.rsplit("/", 1)[-1].lower()
    if name != ".env.example" and any(fnmatch(name, pattern) for pattern in SECRET_FILES):
        return [Finding(path, 0, "FORBIDDEN_FILE", "this kind of file must not be tracked")]
    if name.endswith(BINARY):
        return []
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return [Finding(path, 0, "UNREADABLE", "not UTF-8 text, so it cannot be checked")]
    found = []
    for number, line in enumerate(lines, 1):
        found += [Finding(path, number, "SECRET", label) for label, rule in SECRETS.items() if rule.search(line)]
        if any(not SAFE_DOMAIN.fullmatch(m[1]) for m in EMAIL.finditer(line)):
            found.append(Finding(path, number, "EMAIL", "address outside the reserved example domains"))
        if any(term.lower() in line.lower() for term in forbidden if term):
            found.append(Finding(path, number, "IDENTITY", "forbidden name or term"))
    return found


def ignore_traps(gitignore: str, paths: Iterable[str]) -> list[Finding]:
    """Folder patterns without a leading slash that match a nested Python package."""
    folders = {"/".join(p.split("/")[:-1]) for p in paths if p.endswith(".py") and p.count("/") >= 2}
    found = []
    for number, raw in enumerate(gitignore.splitlines(), 1):
        name = raw.strip().rstrip("/")
        if not name or "/" in name or raw.strip().startswith(("#", "!")):
            continue
        hidden = sorted(f for f in folders if any(fnmatch(part, name) for part in f.split("/")[1:]))
        if hidden:
            found.append(Finding(".gitignore", number, "IGNORE_TRAP", f"hides {hidden[0]}/; use /{name}/"))
    return found


def proof_problem(head_sha: str, proof: TestProof | None) -> str | None:
    """None when the proof is for exactly this commit and fully green."""
    if proof is None:
        return "no test proof"
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha) or proof.commit_sha != head_sha:
        return "the test proof is for another commit"
    if proof.passed <= 0 or proof.failed or proof.skipped or proof.xfailed:
        return "the tests are not fully green"
    return None


def precheck(files: Mapping[str, bytes], forbidden: Sequence[str] = ()) -> list[Finding]:
    found = [f for path, data in files.items() for f in scan_file(path, data, forbidden)]
    if ".gitignore" in files:
        found += ignore_traps(files[".gitignore"].decode("utf-8", "replace"), files)
    else:
        found.append(Finding(".gitignore", 0, "MISSING", ".gitignore not found"))
    return sorted(found)


def main(argv: list[str] | None = None) -> int:
    names = [n for n in sys.stdin.buffer.read().decode("utf-8").split("\0") if n]
    if not names:
        print("hygiene_precheck: no file list on standard input", file=sys.stderr)
        return 2
    found = precheck({n: Path(n).read_bytes() for n in names}, sys.argv[1:] if argv is None else argv)
    for f in found:
        print(f"{f.code} {f.path}:{f.line} {f.message}")
    print(f"hygiene_precheck: {len(names)} files, {len(found)} finding(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
