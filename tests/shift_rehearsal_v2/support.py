"""A small copy of the shift: real PR numbers and branch names, short made-up file contents."""
from __future__ import annotations

from core_os.shift_rehearsal_v2.samples import SAMPLES

BRANCHES = {
    4: "feat/d2-http-gateway-watchdog", 5: "feat/d3-hitl-approval-gate", 6: "feat/d1-runtime-sandbox-reaper",
    7: "feat/c3-kv-cache-and-hygiene", 8: "feat/c1-independent-backups", 9: "feat/d5-adapters-deliverability",
    10: "feat/d4-channels-cluster-onboarding", 11: "feat/c2-control-plane-api", 12: "feat/c5-playwright-e2e-pack",
    13: "feat/c4-control-dashboard-ui", 14: "feat/d2-mega-wiring-webhooks-compliance",
    15: "feat/d1-mega-inbound-scheduler-broker", 16: "feat/c1-mega-dr-storage-heartbeat-devm",
    17: "feat/c4-mega-control-bridge-cli-export", 18: "feat/d3-mega-soak-telemetry-chaos",
    19: "feat/d5-mega-reconciliation-dns-replay", 20: "feat/c2-mega-pg-repos-rls-integration",
    21: "feat/d1-ultra-marathon-core-engines", 22: "feat/c4-ultra-marathon-telemetry-ui-ops",
    23: "feat/c5-mega-security-load-contract-qa", 24: "feat/c1-ultra-marathon-dr-shift-ops",
    25: "feat/d3-ultra-marathon-chaos-rehearsal", 26: "feat/d1-5wave-hardening-warmup-spintax-linter",
    27: "feat/d5-ultra-deliverability-rehearsal", 28: "feat/d4-ultra-channel-governance",
    29: "feat/d3-wave2-soak-replay-forensics", 30: "feat/c3-ultra-hygiene-and-ci-hardening",
    31: "feat/master-shift-p0-eac-c2-c4-hardening",
}
RULES = "tools/check_pr_rules.py"
BASE = {
    ".gitignore": "*.csv\ndumps/\nbackups/\n\n# os\n.DS_Store\n",
    "requirements.txt": "psycopg[binary]>=3.2,<4\ncryptography>=42\npytest>=8\n",
    RULES: 'A = 1\nIMPORT_EXCEPTIONS = {("core_os/eac.py", "urllib")}  # own EAC worker only\nB = 2\n',
    "core_os/eac.py": "import urllib.error\nimport urllib.request\n"
                      "def f(u):\n    return urllib.request.urlopen(urllib.request.Request(u))\n",
    "core_os/db.py": "def a(conn, path):\n    conn.execute(path.read_text())\n",
    "core_os/mbc.py": "def b(conn, clause):\n    conn.execute(f'SELECT 1 {clause}')\n",
}
_CLIENT = "import urllib.error\nimport urllib.request\n\ndef call(u):\n    return urllib.request.Request(u)\n"
FILES = {
    8: {"core_os/backups/sinks.py": "def put(service):\n    return service.files().list(q=f'{1}').execute()\n"},
    10: {"core_os/cluster/dev_memory.py": "def c(conn, sql):\n    conn.execute(sql.format(''), (1,))\n"},
    11: {"api/requirements.txt": "# api\nfastapi>=0.115,<1\npydantic>=2.7,<3\nuvicorn>=0.30,<1\nhttpx>=0.27,<1\n"},
    16: {"tests/dr_heartbeat_devm/stdlib_http.py": _CLIENT,
         "tests/dr_heartbeat_devm/test_r2_transport.py": "from .stdlib_http import http_call\n"},
    17: {"tests/control_bridge/http_wire.py": _CLIENT,
         "tests/control_bridge/test_ops_cli.py": "from .http_wire import HttpWire\n\n"
         "def test_without_an_installed_transport_nothing_is_sent():\n    pass\n"},
    20: {"core_os/db_repositories/connection_pool.py": "def d(conn, path):\n    conn.execute(path.read_text())\n"},
    22: {"core_os/ops_cli/asgi_probe.py": "import asyncio\n"},
    23: {"tests/security_chaos/test_ssrf_and_network_isolation.py":
         'def t(users, opens):\n'
         '    assert users == {"eac.py"} and sorted(opens) == [("eac.py", "Request"), ("eac.py", "urlopen")]\n',
         "tests/security_chaos/test_auth_and_injection_guards.py":
         'def t(n, dynamic):\n    if n.func.attr in ("execute", "executemany"):\n        pass\n'
         '    assert dynamic == ["db.py", "mbc.py"]\n'},
    25: {"core_os/chaos_drills/migration_guard.py":
         "def e(conn, path):\n    conn.execute(path.read_text())\n    conn.execute(path.read_text())\n"},
}
UPDATES = {30: [7], 31: [11, 13, 23]}  # these bring newer copies of files from earlier PRs
FILES[7] = {"apps/kv/index.txt": "v1\n"}
FILES[13] = {"apps/dashboard/proxy.txt": "v1\n"}
FILES[30] = dict(FILES[7])
FILES[31] = {
    "apps/dashboard/proxy.txt": "v2\n",
    "tests/security_chaos/test_auth_and_injection_guards.py":
        FILES[23]["tests/security_chaos/test_auth_and_injection_guards.py"],
    "tests/security_chaos/test_ssrf_and_network_isolation.py":
        'ATTRS = ("urlopen", "Request", "build_opener")\ndef t(users, opens):\n'
        '    assert users == {"eac.py"} and opens == {("eac.py", "Request"), ("eac.py", "build_opener")}\n',
}


def _with_samples() -> dict[int, dict[str, str]]:
    """Add every listed sample to the PR it belongs to, one per line, as valid Python."""
    out = {n: dict(FILES.get(n, {})) for n in BRANCHES}
    for s in SAMPLES:
        text = out[s.pr].get(s.path, "")
        quote = "" if s.old.startswith('"') else '"'
        end = "" if s.old.endswith('"') else '"'
        out[s.pr][s.path] = text + (f"- env {s.old}\n" if s.path.endswith(".md") else
                                    f"x{len(text)} = [{quote}{s.old}{end}]\n" if not s.old.startswith('"dsn"') else
                                    f"x{len(text)} = {{{s.old}\"}}\n")
    for n in out:
        out[n].setdefault(f"docs/handoffs/pr{n}.md", f"handoff {n}\n")
    return out


PR_FILES = _with_samples()


def records(numbers=BRANCHES, **changes) -> list[dict]:
    """Inventory records; changes={"n16": {...}} edits one of them."""
    out = []
    for n in numbers:
        rec = {"number": n, "head": BRANCHES.get(n, f"feat/x{n}"), "sha": f"{n:040x}", "base": "main", "draft": False,
               "updates": UPDATES.get(n, []),
               "paths": sorted(PR_FILES.get(n, {f"docs/handoffs/pr{n}.md": ""}))}
        out.append({**rec, **changes.get(f"n{n}", {})})
    return out
