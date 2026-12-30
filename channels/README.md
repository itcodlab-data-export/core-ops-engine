# channels/ - declarative channel plug-ins (CORE-020)

Each folder is one channel and holds exactly three files, checked by `core_os/cluster/channel_loader.py`:

| File | Holds |
|---|---|
| `policy.yaml` | lane (mail / social), enabled, allowed actions, hourly / daily / weekly limits (never above the pinned ceilings), jurisdictions |
| `connector.yaml` | official OAuth2 / Admin API only, providers, env var NAMES for secrets (never values), scopes, timeout |
| `onboarding.yaml` | the onboarding state order, human-owner approval, warm-up profile |

Rules: strict YAML subset, unknown keys refused, `browser_automation: false`, `official_api_only: true`,
`requires_hitl: true`. Any failed check freezes that channel (`ChannelContractFrozenError`) and the others keep loading.

New channel: copy `_plugin_template/`, rename the folder and every `channel:` value, fill in real allow-listed
values, keep `enabled: false` until the owner has reviewed it. The template itself never activates.
Social channels ship disabled; the shield also keeps automated social sending off.
