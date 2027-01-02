"""Shared attack rig. All names are RFC 2606 (.example), all addresses RFC 5737 or private; no secret is real."""
from __future__ import annotations

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from core_os import mbc
from core_os.eac import InMemoryEAC
from core_os.pause_enforcement import GuardedUPE, SqlEventSink, SqlPauseSource
from tests import helpers

WORKERS = 32


class Rig:
    """One database with the kill switch off, a tenant, the in-memory EAC and a recording provider."""

    def __init__(self, db) -> None:
        self.db, self.eac, self.provider = db, InMemoryEAC(), helpers.RecordingProvider()
        self.sql("INSERT INTO control_kill_switch (id, engaged) VALUES (1, FALSE) ON CONFLICT (id) DO NOTHING")
        self.sql("INSERT INTO tenant_branches VALUES ('mail-b1', 'tenant-a') ON CONFLICT DO NOTHING")

    def sql(self, text, *args):
        with self.db.session() as conn:
            cur = conn.execute(text, args or None)
            return cur.fetchall() if cur.description else None

    def upe(self, source=None, eac=None):
        return GuardedUPE(self.db, eac or self.eac, source=source or SqlPauseSource(self.db),
                          events=SqlEventSink(self.db), branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY)

    def job(self, n: int = 1, **options):
        helpers.make_job(self.db, n, **options)
        return self.claim(n)

    def claim(self, n: int = 1):
        return next(j for j in mbc.claim_batch(self.db, "w1", 64, used_cu_hours=1.0) if j.job_id == f"job-{n}")

    def attempt(self, job) -> tuple[str, str]:
        """authorize + dispatch, as a worker does it."""
        upe = self.upe()
        decision = upe.authorize(job)
        if decision.permit is None:
            return decision.verdict, decision.rule
        result = upe.dispatch(job, decision.permit, self.provider)
        return result.status, result.reason

    def state(self, n: int = 1) -> str:
        return self.sql("SELECT state FROM mbc_jobs WHERE job_id = %s", f"job-{n}")[0]["state"]


@contextmanager
def http_server(answer):
    """A loopback server. `answer(method, path, headers, body)` -> (status, headers, body). Yields (base, seen)."""
    seen: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            headers = {k.lower(): v for k, v in self.headers.items()}
            seen.append((self.path, headers))
            status, extra, raw = answer(self.command, self.path, headers, body)
            self.send_response(status)
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_PUT = _serve

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
