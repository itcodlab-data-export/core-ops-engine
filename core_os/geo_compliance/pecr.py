"""UK PECR corporate-domain guard and the country-scoped relative health benchmark (M5).

PECR: unsolicited B2B email in the UK is only for corporate subscribers, so a UK recipient on a
free or ISP mailbox (likely an individual or sole trader) is blocked. The freemail list is shared
with any other check that needs it.

M5: an account is compared only with accounts of the same country, against that country's
median, so a market with naturally lower reply rates never drags another market's verdict.
"""
from __future__ import annotations

from statistics import median
from typing import Mapping

FREEMAIL_DOMAINS = frozenset("""
gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.in ymail.com rocketmail.com hotmail.com hotmail.co.uk
hotmail.in outlook.com live.com live.co.uk msn.com icloud.com me.com mac.com aol.com aim.com proton.me
protonmail.com pm.me gmx.com gmx.co.uk gmx.net mail.com zoho.com zohomail.in yandex.com tutanota.com tuta.io
fastmail.com hushmail.com btinternet.com btopenworld.com sky.com virginmedia.com ntlworld.com talktalk.net
blueyonder.co.uk tiscali.co.uk plus.com orange.net rediffmail.com inbox.com lycos.com mail.ru
""".split())
UK_BLOCKED_FREEMAIL = "UK_PECR_FREEMAIL_BLOCKED"
OK, WATCH, BAD = "OK", "WATCH", "BAD"


def recipient_domain(address: str) -> str:
    if not isinstance(address, str) or address.count("@") != 1:
        raise ValueError("expected one email address")
    return address.rsplit("@", 1)[1].strip().lower().rstrip(".")


def is_freemail(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    return d in FREEMAIL_DOMAINS or any(d.endswith("." + f) for f in FREEMAIL_DOMAINS)


def pecr_check(country: str, address: str) -> str | None:
    """None when allowed; UK_PECR_FREEMAIL_BLOCKED for a UK recipient on a free / ISP mailbox."""
    if country == "UK" and is_freemail(recipient_domain(address)):
        return UK_BLOCKED_FREEMAIL
    return None


def relative_health(accounts: Mapping[str, tuple[str, float]], *, higher_is_better: bool = True,
                    bad_ratio: float = 0.5, watch_ratio: float = 0.8, min_peers: int = 3) -> dict[str, str]:
    """`accounts`: account_id -> (country, metric). Verdict vs the same country's median only.
    A country with fewer than `min_peers` accounts gets WATCH (not enough peers to judge)."""
    by_country: dict[str, list[float]] = {}
    for country, value in accounts.values():
        by_country.setdefault(country, []).append(float(value))
    out = {}
    for acct, (country, value) in accounts.items():
        peers = by_country[country]
        if len(peers) < min_peers:
            out[acct] = WATCH
            continue
        med = median(peers)
        if higher_is_better:
            ratio = 1.0 if med == 0 else value / med
        else:
            ratio = 1.0 if value == 0 else (med / value if med else 0.0)
        out[acct] = BAD if ratio < bad_ratio else WATCH if ratio < watch_ratio else OK
    return out
