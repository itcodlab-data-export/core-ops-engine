"""Clean plain-text RFC 5322 (formerly 2822) message builder for one-to-one email.

- text/plain UTF-8 only; no HTML part, no X-Mailer header.
- Message-ID is <uuid4@sender_domain> and the domain must equal the From address's domain.
- List-Unsubscribe is always set (mailto on the sender domain, plus an https link with
  List-Unsubscribe-Post one-click when one is given), so the recipient can always opt out.
- Follow-ups: subject is exactly "Re: <original subject>", with In-Reply-To = the parent's
  Message-ID and References = the parent's References followed by the parent's Message-ID.
- `needs_sent_copy` is True when the provider does not save sent mail by itself
  (AUTO_SAVES_SENT False), so the caller files a copy in Sent.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime, parseaddr
from typing import Callable

from ..errors import CoreOSError

_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_MSGID = re.compile(r"^<[^<>@\s]+@[^<>@\s]+>$")


class MimeBuildError(CoreOSError):
    """The message would not be clean, aligned or correctly threaded."""


@dataclass(frozen=True)
class Parent:
    message_id: str
    subject: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class BuiltMessage:
    raw: bytes
    message_id: str
    needs_sent_copy: bool


def _domain_of(address: str) -> str:
    _, addr = parseaddr(address)
    if addr.count("@") != 1:
        raise MimeBuildError("address must be a single mailbox")
    domain = addr.rsplit("@", 1)[1].lower()
    if not _DOMAIN.match(domain):
        raise MimeBuildError("address domain is not valid")
    return domain


def build_message(*, from_addr: str, to_addr: str, subject: str, body: str, sender_domain: str, date: datetime,
                  parent: Parent | None = None, unsubscribe_url: str | None = None,
                  auto_saves_sent: bool = True, make_uuid: Callable[[], uuid.UUID] = uuid.uuid4) -> BuiltMessage:
    sender_domain = sender_domain.lower()
    if _domain_of(from_addr) != sender_domain:
        raise MimeBuildError("Message-ID domain must match the From domain")
    _domain_of(to_addr)
    if date.tzinfo is None:
        raise MimeBuildError("date needs a timezone")
    if "<html" in body.lower() or "\r" in subject or "\n" in subject:
        raise MimeBuildError("body must be plain text and subject a single line")
    if parent is not None:
        if not _MSGID.match(parent.message_id) or any(not _MSGID.match(r) for r in parent.references):
            raise MimeBuildError("parent Message-ID / References malformed")
        want = "Re: " + re.sub(r"(?i)^\s*re:\s*", "", parent.subject).strip()
        if subject != want:
            raise MimeBuildError("follow-up subject must be exactly 'Re: <original subject>'")
    elif re.match(r"(?i)^\s*(re|fwd?|fw)\s*:", subject):
        raise MimeBuildError("a first email cannot pretend to be a reply")
    if unsubscribe_url is not None and not re.match(r"^https://[^\s<>]+$", unsubscribe_url):
        raise MimeBuildError("unsubscribe link must be https")

    msg_id = f"<{make_uuid()}@{sender_domain}>"
    msg = EmailMessage(policy=SMTP)
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = format_datetime(date)
    msg["Message-ID"] = msg_id
    if parent is not None:
        msg["In-Reply-To"] = parent.message_id
        msg["References"] = " ".join((*parent.references, parent.message_id))
    unsub = [f"<mailto:unsubscribe@{sender_domain}?subject=unsubscribe>"]
    if unsubscribe_url is not None:
        unsub.append(f"<{unsubscribe_url}>")
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg["List-Unsubscribe"] = ", ".join(unsub)
    msg.set_content(body, subtype="plain", charset="utf-8")
    return BuiltMessage(msg.as_bytes(), msg_id, needs_sent_copy=not auto_saves_sent)
