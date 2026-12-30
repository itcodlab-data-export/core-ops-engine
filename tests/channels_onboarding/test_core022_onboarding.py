"""CORE-022: authorized account onboarding pipeline (happy path + every fail-closed branch)."""
import logging

import pytest

from core_os.cluster import channel_loader as cl
from core_os.onboarding.models import OnboardingRejected, State
from core_os.onboarding.pipeline import OnboardingPipeline

from .helpers_d4 import (ACCESS, REFRESH, SEED, START, VERIFY, Probe, approval, copy_channels, enable, grant,
                         request, run_all)


def test_happy_path_reaches_warmup(make, broker, domains, caplog):
    caplog.set_level(logging.DEBUG)
    p = make()
    seen = [p.state]
    p.begin(); seen.append(p.state)
    p.check_dns(Probe()); seen.append(p.state)
    p.approve(approval(), grant()); seen.append(p.state)
    p.enroll_warmup(START); seen.append(p.state)
    assert seen == [State.INIT, State.DNS_DELIVERABILITY_CHECK, State.HITL_OAUTH_APPROVAL,
                    State.SECRET_BROKER_VAULT, State.WARMUP_14D_ENROLLED]
    assert p.completed and [h[0] for h in p.history] == [s.value for s in seen]
    assert domains.owner("outreach.example.net") == "ws-1"
    assert set(p.vault_refs) == {"access_token", "refresh_token", "totp_seed"}
    lease = broker.issue_lease("mail-b1", "acct-ws-1", p.vault_refs["access_token"])
    assert broker.redeem(lease) == ACCESS
    assert len(p.warmup_plan) == 14 and p.warmup_plan[0].on == START
    blob = repr(p) + str(p.history) + str(p.vault_refs) + caplog.text + repr(grant()) + repr(request())
    for secret in (ACCESS, REFRESH, SEED, VERIFY):
        assert secret not in blob


def test_social_pipeline_skips_dns_and_warmup(tmp_path, broker, domains):
    root = copy_channels(tmp_path)
    enable(root, "linkedin_official_api")
    contract = cl.load_all(root).require("linkedin_official_api")
    req = request(channel="linkedin_official_api", provider="linkedin_marketing_api")
    p = OnboardingPipeline(req, contract, broker, domains)
    p.begin()
    assert p.state is State.HITL_OAUTH_APPROVAL
    p.approve(approval(), grant(provider="linkedin_marketing_api", scopes=("r_organization_social",),
                                refresh_token=None, totp_seed=None))
    assert p.state is State.SECRET_BROKER_VAULT and p.completed and set(p.vault_refs) == {"access_token"}
    with pytest.raises(OnboardingRejected):
        p.enroll_warmup(START)  # no warm-up step in the social pipeline
    assert p.state is State.REJECTED_FAIL_CLOSED


@pytest.mark.parametrize("kw", [
    {"owner_authorized": False}, {"provider": "zoho_mail_personal"}, {"provider": "meta_graph_api"},
    {"channel": "x_official_api"}, {"workspace_id": "WS 1"}, {"account_id": ""}, {"branch": "../b"},
])
def test_begin_rejects_unauthorized_or_invalid(make, kw):
    p = make(request(**kw))
    with pytest.raises(OnboardingRejected):
        p.begin()
    assert p.state is State.REJECTED_FAIL_CLOSED and not p.completed


def test_domain_isolation_across_workspaces(make):
    run_all(make())
    other = make(request(workspace_id="ws-2", account_id="acct-ws-2"))
    other.begin()
    with pytest.raises(OnboardingRejected):
        other.check_dns(Probe())
    assert "another workspace" in other.reason


@pytest.mark.parametrize("a_kw,g_kw", [
    ({"approved": False}, {}), ({"approver_id": ""}, {}), ({"ticket_ref": ""}, {}),
    ({}, {"provider": "zoho_admin"}), ({}, {"scopes": ()}), ({}, {"scopes": ("mail.send", "admin.full_access")}),
    ({}, {"access_token": ""}),
])
def test_hitl_rejects_without_approval_or_with_bad_grant(make, broker, a_kw, g_kw):
    p = make()
    p.begin()
    p.check_dns(Probe())
    with pytest.raises(OnboardingRejected):
        p.approve(approval(**a_kw), grant(**g_kw))
    assert p.state is State.REJECTED_FAIL_CLOSED and p.vault_refs == {}
    assert ACCESS not in p.reason and ACCESS not in str(p.history)


def test_vault_failure_rejects(make, monkeypatch, broker):
    def broken(*a, **k):
        raise RuntimeError(ACCESS)
    monkeypatch.setattr(broker, "seal", broken)
    p = make()
    p.begin()
    p.check_dns(Probe())
    with pytest.raises(OnboardingRejected):
        p.approve(approval(), grant())
    assert p.vault_refs == {} and ACCESS not in p.reason and "RuntimeError" in p.reason


def test_out_of_order_steps_reject_and_rejected_is_terminal(make):
    p = make()
    with pytest.raises(OnboardingRejected):
        p.check_dns(Probe())  # skipped begin
    assert p.state is State.REJECTED_FAIL_CLOSED
    for step in (p.begin, lambda: p.approve(approval(), grant()), lambda: p.enroll_warmup(START)):
        with pytest.raises(OnboardingRejected):
            step()
    assert p.state is State.REJECTED_FAIL_CLOSED and p.history[-1][0] == "REJECTED_FAIL_CLOSED"
    assert sum(1 for h in p.history if h[0] == "REJECTED_FAIL_CLOSED") == 1


def test_enroll_twice_rejected(make):
    p = make()
    run_all(p)
    with pytest.raises(OnboardingRejected):
        p.enroll_warmup(START)
