"""Wave 4: public hygiene of the scanner itself and of every D4-ULTRA file."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from core_os.channel_governance import hygiene
from core_os.cluster_contracts.handoff_indexer import d4_ultra_paths

from .helpers_ultra import real_domain

ROOT = Path(__file__).resolve().parents[2]
FILES = d4_ultra_paths(ROOT)
MODULES = [p for p in FILES if p.startswith("core_os/") and p.endswith(".py")]
FORBIDDEN_IMPORTS = {"smtplib", "imaplib", "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx",
                     "aiohttp", "selenium", "playwright", "subprocess", "importlib", "os"}


@pytest.mark.parametrize("domain", ["example.com", "send.example.com", "EXAMPLE.ORG", "mx.example.net",
                                    "box.example", "a.b.test", "host.invalid", "dev.localhost"])
def test_reserved_names_pass(domain):
    assert hygiene.is_reserved(domain) and hygiene.scan_text(f"use {domain} here") == []


@pytest.mark.parametrize("stem", ["acme", "shop", "notexample", "example-corp"])
def test_public_domain_flagged(stem):
    assert hygiene.scan_text("see " + real_domain(stem)) == ["text: non-reserved domain"]


def test_lookalike_reserved_suffix_flagged():
    assert hygiene.scan_text("x." + "example" + "." + "com" + "." + "io")


def test_public_email_flagged_reserved_email_passes():
    assert hygiene.scan_text("ops@" + real_domain()) and not hygiene.scan_text("ops@example.com")


@pytest.mark.parametrize("text", ["mail.send", "pages.manage_posts", "tweet.write", "policy.yaml",
                                  "core_os.channel_governance", "v=spf1 -all", "1767000000000"])
def test_non_domains_pass(text):
    assert hygiene.scan_text(text) == []


@pytest.mark.parametrize("value", [
    "gh" + "p_" + "A" * 36, "AK" + "IA" + "B" * 16, "xo" + "xb-" + "1" * 24, "sk-" + "live-" + "c" * 24,
    "token = " + "Q" * 30, "password: " + "w" * 24, "-----BEGIN " + "PRIVATE KEY-----",
])
def test_secret_like_flagged(value):
    assert hygiene.scan_text(value) == ["text: secret-like value"]


def test_phone_flagged():
    assert hygiene.scan_text("call +44 " + "2079460000") == ["text: phone number"]


def test_scan_doc_walks_keys_and_values():
    doc = {"a": [{"b": "ops@" + real_domain()}], real_domain("k"): 1}
    out = hygiene.scan_doc(doc, "f.yaml")
    assert out == sorted(["f.yaml:a[0].b: non-reserved domain", f"f.yaml:{real_domain('k')}: non-reserved domain"])


def test_findings_never_echo_the_value():
    assert "Q" * 5 not in " ".join(hygiene.scan_text("token=" + "Q" * 40, "w"))


def test_suite_has_files():
    assert len(MODULES) >= 9 and any(p.startswith("tests/") for p in FILES)


@pytest.mark.parametrize("rel", FILES)
def test_file_is_publicly_clean(rel):
    assert hygiene.scan_text((ROOT / rel).read_text(encoding="utf-8"), rel) == []


@pytest.mark.parametrize("rel", MODULES)
def test_module_under_150_lines(rel):
    assert len((ROOT / rel).read_text(encoding="utf-8").splitlines()) < 150


@pytest.mark.parametrize("rel", MODULES)
def test_module_has_no_network_or_outbound_code(rel):
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            assert not {a.name.split(".")[0] for a in n.names} & FORBIDDEN_IMPORTS
        if isinstance(n, ast.ImportFrom) and not n.level:
            assert (n.module or "").split(".")[0] not in FORBIDDEN_IMPORTS
        assert not (isinstance(n, ast.Attribute) and n.attr in {"send", "CHECKS"})
        assert not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"eval", "exec"})


@pytest.mark.parametrize("rel", MODULES)
def test_module_never_writes_files(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    assert "write_text(" not in text and "write_bytes(" not in text and "open(" not in text
