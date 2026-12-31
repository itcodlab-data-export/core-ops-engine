"""The Master Shift Fix Manifest: plain data, JSON for machines, Markdown for the handoff."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

MOUNT_LINES = (
    "cp core_os/db_repositories/schema/003_control_plane.sql migrations/003_control_plane.sql",
    "cp core_os/db_repositories/schema/004_control_plane_rls.sql migrations/004_control_plane_rls.sql",
    "uvicorn core_os.db_repositories.api_bridge:create_control_app --factory",
)


@dataclass
class ShiftManifest:
    base: str = ""
    branches: dict[str, str] = field(default_factory=dict)  # merged cleanly: name -> commit
    conflicts: dict[str, list[str]] = field(default_factory=dict)  # not merged: name -> files
    overlaps: dict[str, list[str]] = field(default_factory=dict)  # file -> branches that all changed it
    shadowed_modules: list[str] = field(default_factory=list)
    tests: dict[str, int] = field(default_factory=dict)
    failures: list[dict[str, str]] = field(default_factory=list)
    passes_alone: list[str] = field(default_factory=list)  # failed in the full run, passed when rerun
    tests_after_mount: dict[str, int] = field(default_factory=dict)  # proposed migrations copied in
    failures_after_mount: list[str] = field(default_factory=list)  # only the new ones
    leaks: list[dict[str, str]] = field(default_factory=list)
    wiring: dict[str, int] = field(default_factory=dict)
    root_requirements_to_add: list[str] = field(default_factory=list)
    dependency_problems: list[str] = field(default_factory=list)
    mount_lines: list[str] = field(default_factory=lambda: list(MOUNT_LINES))
    errors: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.conflicts or self.failures or self.leaks or self.dependency_problems or self.errors
                    or self.shadowed_modules or self.failures_after_mount) and self.tests.get("passed", 0) > 0

    def to_json(self) -> str:
        return json.dumps({"clean": self.clean, **asdict(self)}, indent=2, sort_keys=True)

    def to_markdown(self) -> str:
        def rows(items: list[str]) -> list[str]:
            return [f"- {i}" for i in items] or ["- none"]
        out = [f"Base `{self.base}`. Clean: **{'yes' if self.clean else 'no'}**.", "", "Branches merged:"]
        out += rows([f"`{b}` at `{sha}`" for b, sha in self.branches.items()])
        out += ["", "Merge conflicts:", *rows([f"`{b}`: {', '.join(f)}" for b, f in self.conflicts.items()])]
        out += ["", "Files changed by more than one branch:",
                *rows([f"`{f}`: {', '.join(b)}" for f, b in self.overlaps.items()])]
        out += ["", "Module and package with the same name:", *rows(self.shadowed_modules)]
        out += ["", f"Combined tests: {self.tests}. API wiring check: {self.wiring}.", "", "Failing tests:"]
        out += rows([f"`{f['test']}`: {f['message']}" for f in self.failures])
        out += ["", f"With the proposed migrations copied in: {self.tests_after_mount}. New failures:",
                *rows([f"`{t}`" for t in self.failures_after_mount])]
        out += ["", "Failures that passed when rerun alone (timing or test order):", *rows([f"`{t}`" for t in self.passes_alone])]
        out += ["", "Leak gate findings:", *rows([f"`{x['file']}:{x['line']}` [{x['rule']}]" for x in self.leaks])]
        out += ["", "Add to root `requirements.txt`:", *rows([f"`{x}`" for x in self.root_requirements_to_add])]
        out += ["", "Dependency problems:", *rows(self.dependency_problems)]
        out += ["", "Mount steps:", *rows([f"`{x}`" for x in self.mount_lines])]
        out += ["", "Harness errors:", *rows(self.errors)]
        return "\n".join(out) + "\n"
