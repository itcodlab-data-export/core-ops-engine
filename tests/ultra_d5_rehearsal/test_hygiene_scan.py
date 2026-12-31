"""Wave 4: C3-style leak scan over every file this branch adds (0 violations expected)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PATHS = ["core_os/swap_approval_gate", "core_os/deliverability_rehearsal", "core_os/reconciliation_fixtures",
         "tests/ultra_d5_rehearsal", "docs/handoffs/d5_ultra_report.md"]
FILES = sorted(p for base in PATHS for p in ([ROOT / base] if (ROOT / base).is_file()
                                              else (ROOT / base).rglob("*.py")) if p.exists())
EMAIL = re.compile(r"(?<![\\\w.%+-])[\w.%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
RESERVED = (".example", ".test", ".invalid")
SECRETS = [re.compile(p) for p in (r"AIza[\w-]{8,}", r"gh[pousr]_[A-Za-z0-9]{8,}", r"github_pat_[A-Za-z0-9_]{8,}",
                                   r"(?<![A-Za-z0-9])sk-[A-Za-z0-9][\w-]{7,}", r"AKIA[0-9A-Z]{8,}",
                                   r"BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY")]
DEPLOY = re.compile(r"(?:[a-z0-9-]+\.)+(?:workers\.dev|pages\.dev|vercel\.app|onrender\.com|neon\.tech)\b", re.I)
# built reversed: no plain form of the owner words exists in the repo
OWN_WORDS = re.compile("|".join(map(re.escape, ["moc.baldocti"[::-1], "ziaf"[::-1], "9nahk"[::-1]])), re.I)


def test_scan_covers_new_files():
    assert len(FILES) >= 15


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_file_is_publishable(path):
    text = path.read_text(encoding="utf-8")
    bad = [m.group(1) for m in EMAIL.finditer(text)
           if not m.group(1).lower().endswith(RESERVED) and not m.group(1).lower().startswith("example.")]
    assert bad == [], "real-looking email domain"
    assert not any(p.search(text) for p in SECRETS), "secret-like value"
    assert not DEPLOY.search(text), "deployment host"
    assert not OWN_WORDS.search(text), "own domain or founder name"
    assert len(text.splitlines()) < 150, "module over 150 lines"
