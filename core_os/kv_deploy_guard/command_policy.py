"""The only two commands that may deploy the cache worker, and why any other one is refused."""
from __future__ import annotations

import shlex
from typing import Sequence

WORKING_DIR = "apps/kv-cache-worker"
RENDER = ("node", "scripts/render-deploy-config.mjs")
DEPLOY = ("npx", "wrangler", "deploy", "-c", "dist/wrangler.deploy.json")
_RUNNERS = {"npm", "pnpm", "yarn", "bun"}


def safe_commands() -> list[dict[str, object]]:
    """Argument lists, not shell text. The namespace id is named here, never shown."""
    return [{"cwd": WORKING_DIR, "argv": list(RENDER), "needs_env": ["KV_NAMESPACE_ID"]},
            {"cwd": WORKING_DIR, "argv": list(DEPLOY), "needs_env": []}]


def command_problem(command: str | Sequence[str]) -> str | None:
    """None only for the two exact commands above."""
    if isinstance(command, str):
        try:
            argv = shlex.split(command)
        except ValueError:
            return "COMMAND_UNREADABLE"
    else:
        argv = list(command)
    if tuple(argv) in (RENDER, DEPLOY):
        return None
    words = [w.lower().removesuffix(".cmd").rsplit("/", 1)[-1] for w in argv]
    if any(w in _RUNNERS for w in words) and any(w.split(":")[0] == "deploy" for w in words):
        return "LEGACY_DEPLOY_COMMAND"  # the package script deploys the unguarded entry
    if "wrangler" in words and ("deploy" in words or "publish" in words):
        return "UNGUARDED_WRANGLER_DEPLOY"
    return "COMMAND_NOT_ALLOWED"
