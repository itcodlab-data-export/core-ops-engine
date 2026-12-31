"""The network clients that wait outside core_os for a reviewed exception in gate R12, with the test edits a move needs."""
from __future__ import annotations

from dataclasses import dataclass

Edit = tuple[str, str]


@dataclass(frozen=True)
class Target:
    source: str
    dest: str
    test_edits: tuple[tuple[str, tuple[Edit, ...]], ...] = ()


TARGETS = (
    Target("tests/control_bridge/http_wire.py", "core_os/ops_cli/http_wire.py", (
        ("tests/control_bridge/test_ops_cli.py", (
            ("from core_os.ops_cli.cli import main\n\nfrom .http_wire import HttpWire\n",
             "from core_os.ops_cli.cli import main\nfrom core_os.ops_cli.http_wire import HttpWire\n\n"),
            ("import io\nimport json\nimport threading\n", "import io\nimport json\nimport sys\nimport threading\n"),
            # This test proves the refusal without a client. Once the client is in place, it has to be hidden first.
            ("def test_without_an_installed_transport_nothing_is_sent():\n",
             "def test_without_an_installed_transport_nothing_is_sent(monkeypatch):\n"
             "    monkeypatch.setitem(sys.modules, \"core_os.ops_cli.http_wire\", None)\n"),
        )),
    )),
    Target("tests/dr_heartbeat_devm/stdlib_http.py", "core_os/dr_storage/stdlib_http.py", (
        ("tests/dr_heartbeat_devm/test_r2_transport.py", (
            ("from .stdlib_http import", "from core_os.dr_storage.stdlib_http import"),
        )),
    )),
)
