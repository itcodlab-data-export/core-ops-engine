"""Two-string reply split (OS1 + MA6).

`visible_reply` is what the person actually wrote: the quoted thread and the signature are cut
off BEFORE any intent or opt-out check, so the opt-out line of our own quoted footer can never
read as an opt-out. `full_body` is kept untouched for cross-domain referral matching.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_QUOTE_STARTS = (
    re.compile(r"^\s*>"),                                                    # > quoted line
    re.compile(r"^\s*On .{3,200}wrote:\s*$", re.I),                          # On <date>, <name> wrote:
    re.compile(r"^\s*-{2,}\s*(Original Message|Forwarded message)\s*-{2,}\s*$", re.I),
    re.compile(r"^\s*_{10,}\s*$"),                                           # Outlook separator line
    re.compile(r"^\s*From:\s.+$", re.I),                                     # Outlook header block
    re.compile(r"^\s*Le .{3,200}a écrit\s*:\s*$", re.I),
    re.compile(r"^\s*Am .{3,200}schrieb .{0,100}:\s*$", re.I),
)
_SIGNATURE_STARTS = (
    re.compile(r"^--\s?$"),                                                  # RFC 3676 "-- "
    re.compile(r"^\s*Sent from my \w+", re.I),
    re.compile(r"^\s*Get Outlook for \w+", re.I),
)
_OPT_OUT = re.compile(
    r"(?i)\b(unsubscribe|opt[\s-]?out|remove me|take me off|stop (emailing|contacting|sending)|"
    r"do not (email|contact)|don't (email|contact)|no thanks|not interested|leave me alone)\b")


@dataclass(frozen=True)
class SplitReply:
    visible_reply: str
    full_body: str


def split_reply(full_body: str) -> SplitReply:
    text = (full_body or "").replace("\r\n", "\n").replace("\r", "\n")
    kept: list[str] = []
    for line in text.split("\n"):
        if any(p.match(line) for p in _QUOTE_STARTS) or any(p.match(line) for p in _SIGNATURE_STARTS):
            break
        kept.append(line)
    return SplitReply("\n".join(kept).strip(), full_body or "")


def is_opt_out(visible_reply: str) -> bool:
    """Only ever called on the visible part."""
    return bool(_OPT_OUT.search(visible_reply or ""))


def opt_out_from_reply(full_body: str) -> bool:
    return is_opt_out(split_reply(full_body).visible_reply)
