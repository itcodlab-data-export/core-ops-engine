"""CORE-021: read-only analytics (SI*) and media job (VE) adapters, fully mocked."""
import pytest

from core_os.adapters.analytics_adapter import ReadOnlyAnalyticsAdapter
from core_os.adapters.base import AdapterError, ReadOnlyViolation
from core_os.adapters.media_adapter import (MediaEngineAdapter, MediaJob, MetadataNotStripped, assert_stripped,
                                            verify_stripped)
from core_os.errors import ProviderContractChanged

from .fakes import ENV, FakeTransport, cfg, resp


def test_analytics_requires_ads_read_and_refuses_write_scopes():
    ReadOnlyAnalyticsAdapter(FakeTransport(), cfg("ANALYTICS"), ["ads_read", "read_insights"])
    for scopes in (["read_insights"], ["ads_read", "ads_management"], ["ads_read", "pages_manage_posts"],
                   ["ads_read", "custom_write"]):
        with pytest.raises(ReadOnlyViolation):
            ReadOnlyAnalyticsAdapter(FakeTransport(), cfg("ANALYTICS"), scopes)


@pytest.mark.parametrize("method,path,params", [
    ("POST", "act_1/campaigns", None), ("DELETE", "123", None), ("PUT", "123", None), ("PATCH", "123", None),
    ("GET", "act_1/campaigns/create", None), ("GET", "123/pause", None), ("GET", "123", {"method": "post"}),
    ("GET", "123", {"_method": "DELETE"}), ("GET", "123/duplicate", None), ("GET", "act_1/adsets/update", None)])
def test_analytics_hard_rejects_every_write_or_mutate_verb(method, path, params):
    t = FakeTransport()
    a = ReadOnlyAnalyticsAdapter(t, cfg("ANALYTICS"), ["ads_read"])
    with pytest.raises(ReadOnlyViolation):
        a.request(method, path, params)
    assert t.calls == []


def test_analytics_reads_insights_with_get_only():
    t = FakeTransport(resp(200, data=[{"spend": "10.5"}]))
    a = ReadOnlyAnalyticsAdapter.from_env(t, ["ads_read"], ENV)
    body = a.insights("act_123", ["spend", "impressions", "effective_status"])
    assert body["data"][0]["spend"] == "10.5"
    method, url, _, json_body = t.calls[0]
    assert method == "GET" and json_body is None
    assert url == ("https://graph.example.test/v1/act_123/insights?date_preset=last_7d"
                   "&fields=spend,impressions,effective_status")
    with pytest.raises(AdapterError):
        a.get("act_1/insights", {"fields": "spend&method=post"})
    with pytest.raises(ProviderContractChanged):
        ReadOnlyAnalyticsAdapter(FakeTransport(resp(403)), cfg("ANALYTICS"), ["ads_read"]).get("act_1")


def test_media_submit_poll_contract():
    t = FakeTransport(resp(202, job_id="job_abc123"), resp(200, status="running"),
                      resp(200, status="succeeded", output_ref="out/clip-1.mp4"), resp(200, status="weird"))
    m = MediaEngineAdapter.from_env(t, ENV)
    assert m.submit({"template_ref": "t1", "input_ref": "in/raw-1.mp4"}, "ik_m1") == "job_abc123"
    assert t.calls[0][3]["strip_metadata"] is True and t.calls[0][3]["idempotency_key"] == "ik_m1"
    assert m.poll("job_abc123").status == "RUNNING"
    assert m.poll("job_abc123") == MediaJob("job_abc123", "DONE", "out/clip-1.mp4")
    with pytest.raises(ProviderContractChanged):
        m.poll("job_abc123")
    with pytest.raises(AdapterError):
        m.poll("../etc")
    with pytest.raises(AdapterError):
        m.submit({"template_ref": "t1"}, "ik")


def test_media_metadata_verifier_hook():
    jpeg_with_exif = b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00*GPSLatitude"
    png_with_text = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0ctEXtComment\x00x"
    clean = b"\xff\xd8\xff\xdb\x00\x43" + b"\x00" * 64
    assert verify_stripped(jpeg_with_exif) == ["EXIF", "GPS"]
    assert verify_stripped(png_with_text) == ["PNG_TEXT"]
    assert verify_stripped(clean) == []
    assert_stripped(clean)
    m = MediaEngineAdapter(FakeTransport(), cfg("MEDIA_ENGINE"))
    done = MediaJob("job_abc123", "DONE", "out/x.mp4")
    assert m.finish(done, clean) is done
    with pytest.raises(MetadataNotStripped):
        m.finish(done, jpeg_with_exif)
    with pytest.raises(AdapterError):
        m.finish(MediaJob("job_abc123", "RUNNING"), clean)
