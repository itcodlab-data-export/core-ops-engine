"""Clean plain-text MIME: aligned Message-ID, List-Unsubscribe, correct follow-up threading."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from email import message_from_bytes
from email.policy import default

import pytest

from core_os.copy_engine.clean_mime import MimeBuildError, Parent, build_message

DATE = datetime(2026, 12, 30, 9, 30, tzinfo=timezone.utc)
FIXED = uuid.UUID("12345678-1234-5678-1234-567812345678")
BASE = dict(from_addr="Asha Rao <asha@mail.example.com>", to_addr="lee@example.org", subject="Quick site question",
            body="Hi Lee,\n\nShort plain note.\n", sender_domain="mail.example.com", date=DATE,
            make_uuid=lambda: FIXED)


def parsed(**over):
    built = build_message(**{**BASE, **over})
    return built, message_from_bytes(built.raw, policy=default)


def test_first_email_headers():
    built, msg = parsed()
    assert built.message_id == f"<{FIXED}@mail.example.com>" == msg["Message-ID"]
    assert msg.get_content_type() == "text/plain" and msg.get_content_charset() == "utf-8"
    assert not msg.is_multipart()
    assert msg.get_content().replace("\r\n", "\n") == "Hi Lee,\n\nShort plain note.\n"
    assert b"\r\n" in built.raw and b"\n\n" not in built.raw.replace(b"\r\n", b"")  # CRLF on the wire
    assert msg["X-Mailer"] is None and msg["In-Reply-To"] is None and msg["References"] is None
    assert msg["List-Unsubscribe"] == "<mailto:unsubscribe@mail.example.com?subject=unsubscribe>"
    assert msg["List-Unsubscribe-Post"] is None
    assert msg["Date"] == "Wed, 30 Dec 2026 09:30:00 +0000"


def test_one_click_unsubscribe_when_https_link_given():
    _, msg = parsed(unsubscribe_url="https://mail.example.com/u/abc")
    assert msg["List-Unsubscribe"].endswith("<https://mail.example.com/u/abc>")
    assert msg["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"


def test_message_id_is_unique_uuid4_by_default():
    a = build_message(**{**BASE, "make_uuid": uuid.uuid4})
    b = build_message(**{**BASE, "make_uuid": uuid.uuid4})
    assert a.message_id != b.message_id and a.message_id.endswith("@mail.example.com>")


@pytest.mark.parametrize("domain", ["example.com", "other.example.com", "mail.example.org"])
def test_message_id_domain_must_align_with_from(domain):
    with pytest.raises(MimeBuildError, match="must match"):
        build_message(**{**BASE, "sender_domain": domain})


def test_follow_up_threading():
    parent = Parent("<first@mail.example.com>", "Quick site question", ("<zero@mail.example.com>",))
    _, msg = parsed(subject="Re: Quick site question", parent=parent)
    assert msg["In-Reply-To"] == "<first@mail.example.com>"
    assert msg["References"] == "<zero@mail.example.com> <first@mail.example.com>"


def test_follow_up_to_a_reply_keeps_single_re():
    parent = Parent("<p@mail.example.com>", "Re: Quick site question")
    _, msg = parsed(subject="Re: Quick site question", parent=parent)
    assert msg["Subject"] == "Re: Quick site question"


@pytest.mark.parametrize("subject", ["Quick site question", "RE: Quick site question", "Re: quick site question",
                                     "Re:  Quick site question", "Fwd: Quick site question"])
def test_follow_up_subject_must_be_exact(subject):
    with pytest.raises(MimeBuildError, match="exactly"):
        build_message(**{**BASE, "subject": subject, "parent": Parent("<p@mail.example.com>", "Quick site question")})


@pytest.mark.parametrize("subject", ["Re: Quick site question", "Fwd: hello", "FW: hello"])
def test_first_email_cannot_fake_a_reply(subject):
    with pytest.raises(MimeBuildError, match="pretend"):
        build_message(**{**BASE, "subject": subject})


@pytest.mark.parametrize("over,match", [
    ({"parent": Parent("not-an-id", "Quick site question"), "subject": "Re: Quick site question"}, "malformed"),
    ({"parent": Parent("<a@b.example>", "Quick site question", ("bad",)), "subject": "Re: Quick site question"},
     "malformed"),
    ({"body": "<html><body>x</body></html>"}, "plain text"),
    ({"subject": "two\nlines"}, "single line"),
    ({"date": DATE.replace(tzinfo=None)}, "timezone"),
    ({"to_addr": "a@b@c.example.com"}, "single mailbox"),
    ({"to_addr": "nobody"}, "single mailbox"),
    ({"to_addr": "x@bad_domain"}, "not valid"),
    ({"unsubscribe_url": "http://mail.example.com/u"}, "https"),
])
def test_bad_inputs_refused(over, match):
    with pytest.raises(MimeBuildError, match=match):
        build_message(**{**BASE, **over})


@pytest.mark.parametrize("auto_saves,needs_copy", [(True, False), (False, True)])
def test_auto_saves_sent_flag(auto_saves, needs_copy):
    assert build_message(**{**BASE, "auto_saves_sent": auto_saves}).needs_sent_copy is needs_copy
