"""VE: async media job contract with the video engine + metadata stripping verifier.

submit() queues a render job and returns its id; poll() maps the engine status.
verify_stripped() scans the finished file for EXIF / XMP / GPS / text metadata, so no
location or device data from source footage leaks into delivered media (privacy hook).
Env: MEDIA_ENGINE_BASE_URL, MEDIA_ENGINE_TOKEN.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from ..errors import ProviderContractChanged
from .base import AdapterError, EndpointConfig, Transport

ENV_PREFIX = "MEDIA_ENGINE"
STATUS_MAP = {"queued": "QUEUED", "running": "RUNNING", "succeeded": "DONE", "failed": "FAILED",
              "cancelled": "FAILED"}
TERMINAL = {"DONE", "FAILED"}
JOB_ID = re.compile(r"^[A-Za-z0-9_\-]{6,80}$")

# marker -> label. Byte signatures of metadata blocks in JPEG, PNG, WebP, MP4/MOV and TIFF.
METADATA_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"Exif\x00\x00", "EXIF"),
    (b"http://ns.adobe.com/xap/1.0/", "XMP"),
    (b"<x:xmpmeta", "XMP"),
    (b"eXIf", "PNG_EXIF"),
    (b"tEXt", "PNG_TEXT"),
    (b"iTXt", "PNG_TEXT"),
    (b"zTXt", "PNG_TEXT"),
    (b"\xa9xyz", "MP4_GPS"),
    (b"com.apple.quicktime.location", "MOV_GPS"),
    (b"com.apple.quicktime.make", "MOV_DEVICE"),
    (b"GPSLatitude", "GPS"),
)


class MetadataNotStripped(AdapterError):
    def __init__(self, found: list[str]) -> None:
        super().__init__(f"metadata still present: {','.join(found)}")
        self.found = found


def verify_stripped(data: bytes) -> list[str]:
    """Return the metadata kinds still present (empty list = clean)."""
    found = {label for marker, label in METADATA_MARKERS if marker in data}
    return sorted(found)


def assert_stripped(data: bytes) -> None:
    found = verify_stripped(data)
    if found:
        raise MetadataNotStripped(found)


@dataclass(frozen=True)
class MediaJob:
    job_id: str
    status: str
    output_ref: str | None = None


class MediaEngineAdapter:
    def __init__(self, transport: Transport, config: EndpointConfig) -> None:
        self._t, self._cfg = transport, config

    @classmethod
    def from_env(cls, transport: Transport, env: Mapping[str, str] | None = None) -> "MediaEngineAdapter":
        return cls(transport, EndpointConfig.from_env(ENV_PREFIX, env))

    def __repr__(self) -> str:
        return f"MediaEngineAdapter({self._cfg!r})"

    def submit(self, spec: Mapping[str, Any], idempotency_key: str) -> str:
        if not spec.get("template_ref") or not spec.get("input_ref"):
            raise AdapterError("media job needs template_ref and input_ref")
        body = {"idempotency_key": idempotency_key, "strip_metadata": True, **dict(spec)}
        resp = self._t.request("POST", self._cfg.url("v1/jobs"), headers=self._cfg.headers(), json_body=body)
        job_id = resp.body.get("job_id")
        if resp.status not in (200, 201, 202) or not isinstance(job_id, str) or not JOB_ID.match(job_id):
            raise ProviderContractChanged("media engine submit contract mismatch")
        return job_id

    def poll(self, job_id: str) -> MediaJob:
        if not JOB_ID.match(job_id):
            raise AdapterError("bad media job id")
        resp = self._t.request("GET", self._cfg.url(f"v1/jobs/{job_id}"), headers=self._cfg.headers())
        status = STATUS_MAP.get(str(resp.body.get("status", "")).lower())
        if resp.status != 200 or status is None:
            raise ProviderContractChanged("media engine status not recognised")
        ref = resp.body.get("output_ref") if status == "DONE" else None
        if status == "DONE" and not isinstance(ref, str):
            raise ProviderContractChanged("finished media job has no output_ref")
        return MediaJob(job_id, status, ref)

    def finish(self, job: MediaJob, output: bytes) -> MediaJob:
        """Verifier hook: a DONE job is only released if its file carries no metadata."""
        if job.status != "DONE":
            raise AdapterError("job is not finished")
        assert_stripped(output)
        return job
