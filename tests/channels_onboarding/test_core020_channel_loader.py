"""CORE-020 Part A: 3-YAML channel loader, fail-closed freeze."""
import pytest

from core_os.cluster import channel_loader as cl
from core_os.cluster.channel_schema import FILES
from core_os.cluster.errors import ChannelContractFrozenError, ChannelDisabledError

from .helpers_d4 import ALL_CHANNELS, copy_channels, edit, enable


def test_all_five_shipped_channels_are_valid():
    reg = cl.load_all()
    assert sorted(reg.contracts) == list(ALL_CHANNELS) and reg.frozen == {}
    assert reg.active == ["email"]  # social channels ship disabled; the template never activates
    for name in ALL_CHANNELS:
        c = reg.contracts[name]
        assert len(c.digest) == 64 and c.policy["official_api_only"] is True
        assert c.connector["browser_automation"] is False and c.onboarding["approval"] == "human_owner"


@pytest.mark.parametrize("name", ALL_CHANNELS)
def test_each_template_loads_alone(name):
    c = cl.load_channel(cl.CHANNELS_DIR / name)
    assert c.name == name and set(FILES)


def test_contract_is_read_only():
    c = cl.load_channel(cl.CHANNELS_DIR / "email")
    with pytest.raises(TypeError):
        c.policy["enabled"] = False  # type: ignore[index]
    with pytest.raises(AttributeError):
        c.policy["allowed_actions"].append("x")  # type: ignore[union-attr]


def test_disabled_and_template_refused():
    reg = cl.load_all()
    for name in ("meta_official_api", "_plugin_template"):
        with pytest.raises(ChannelDisabledError):
            reg.require(name)
    with pytest.raises(ChannelContractFrozenError):
        reg.require("does_not_exist")
    assert reg.require("email").lane == "mail"


def test_template_stays_inactive_even_if_enabled(tmp_path):
    root = copy_channels(tmp_path)
    enable(root, "_plugin_template")
    reg = cl.load_all(root)
    assert "_plugin_template" not in reg.active and not reg.contracts["_plugin_template"].enabled


BROKEN = [
    ("email", "policy.yaml", "lane: mail", "lane: mail\nlane: social", "duplicate key"),
    ("email", "policy.yaml", "lane: mail", "lane:\tmail", "tab"),
    ("email", "policy.yaml", "limits:", "limits: {hourly: 1}", "unsupported"),
    ("email", "policy.yaml", "hourly: 10", "hourly: 11", "limits.hourly"),
    ("email", "policy.yaml", "daily: 40", "daily: 5", "rise"),
    ("email", "policy.yaml", "official_api_only: true", "official_api_only: false", "official_api_only"),
    ("email", "policy.yaml", "requires_hitl: true", "requires_hitl: false", "requires_hitl"),
    ("email", "policy.yaml", "process_unsubscribe", "cold_outreach_blast", "allowed_actions"),
    ("email", "policy.yaml", "[US, IN, UK]", "[US, DE]", "jurisdictions"),
    ("email", "policy.yaml", "enabled: true", "enabled: yes", "wrong type"),
    ("email", "policy.yaml", "contract_version: 1", "contract_version: 2", "contract_version"),
    ("email", "policy.yaml", "channel: email", "channel: other", "directory name"),
    ("email", "policy.yaml", "lane: mail", "lane: mail\nextra_key: 1", "unknown key"),
    ("email", "connector.yaml", "browser_automation: false", "browser_automation: true", "browser_automation"),
    ("email", "connector.yaml", "timeout_s: 20", "timeout_s: 600", "timeout_s"),
    ("email", "connector.yaml", "auth_mode: admin_api", "auth_mode: password_login", "auth_mode"),
    ("email", "connector.yaml", "zoho_admin]", "zoho_admin, unofficial_api]", "providers"),
    ("email", "connector.yaml", "- CHANNEL_EMAIL_OAUTH_CLIENT_ID", "- abc123literalvalue", "secret_refs"),
    ("email", "connector.yaml", "api_base_env: CHANNEL_EMAIL_API_BASE", "api_base_env: https://x.test", "api_base_env"),
    ("email", "connector.yaml", "timeout_s: 20", "timeout_s: 20\nrotating_proxy_pool: true", "forbidden"),
    ("email", "connector.yaml", "mail.read,", "mail.read, captcha.solver,", "forbidden"),
    ("email", "onboarding.yaml", "  - DNS_DELIVERABILITY_CHECK\n", "", "pipeline"),
    ("email", "onboarding.yaml", "approval: human_owner", "approval: auto", "approval"),
    ("email", "onboarding.yaml", "warmup_profile: shield_ramp_14d", "warmup_profile: none", "warmup_profile"),
    ("meta_official_api", "policy.yaml", "reply_inbound_comment", "send_owned_mailbox", "allowed_actions"),
    ("meta_official_api", "policy.yaml", "hourly: 2", "hourly: 4", "limits.hourly"),
    ("x_official_api", "onboarding.yaml", "warmup_profile: none", "warmup_profile: shield_ramp_14d",
     "warmup_profile"),
]


@pytest.mark.parametrize("channel,file,old,new,needle", BROKEN)
def test_invalid_contract_freezes_only_that_channel(tmp_path, channel, file, old, new, needle):
    root = copy_channels(tmp_path)
    edit(root, channel, file, old, new)
    reg = cl.load_all(root)
    assert channel in reg.frozen and channel not in reg.contracts
    assert needle in reg.frozen[channel]
    assert set(reg.contracts) == set(ALL_CHANNELS) - {channel}  # the rest still load
    with pytest.raises(ChannelContractFrozenError) as err:
        reg.require(channel)
    assert err.value.channel == channel


def test_missing_file_and_binary_file_freeze(tmp_path):
    root = copy_channels(tmp_path)
    (root / "email" / "connector.yaml").unlink()
    (root / "x_official_api" / "policy.yaml").write_bytes(b"\xff\xfe\x00bad")
    reg = cl.load_all(root)
    assert "missing file" in reg.frozen["email"] and "UTF-8" in reg.frozen["x_official_api"]


def test_new_directory_without_contract_is_frozen(tmp_path):
    root = copy_channels(tmp_path)
    (root / "new_channel").mkdir()
    assert "missing file" in cl.load_all(root).frozen["new_channel"]


def test_diagnostics_never_echo_values(tmp_path):
    root = copy_channels(tmp_path)
    leak = "SuperSecretValue123"
    edit(root, "email", "connector.yaml", "- CHANNEL_EMAIL_OAUTH_CLIENT_ID", f"- {leak}")
    edit(root, "email", "policy.yaml", "lane: mail", f"lane: {leak.lower()}")
    reason = cl.load_all(root).frozen["email"]
    assert leak not in reason and leak.lower() not in reason and "secret_refs" in reason


def test_runtime_freeze_blocks_further_use():
    reg = cl.load_all()
    reg.freeze("email", "provider contract changed: value=abc{}")
    with pytest.raises(ChannelContractFrozenError) as err:
        reg.require("email")
    assert "{" not in err.value.reason and reg.active == []


def test_missing_channels_root_gives_empty_registry(tmp_path):
    reg = cl.load_all(tmp_path / "nope")
    assert reg.contracts == {} and reg.active == []
