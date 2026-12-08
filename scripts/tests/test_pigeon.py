#!/usr/bin/env python3
"""Offline unit tests for pigeon SMTP compose, proxy wrapping, redaction, and Sent-folder APPEND."""
from __future__ import annotations

import contextlib
import smtplib
import ssl
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "docker/pigeon"))

import pigeon_smtp  # noqa: E402


def _norm(recipients, subject, body):
    if not recipients:
        return None, "empty recipients"
    return {"recipients": list(recipients), "subject": subject, "body": body}, ""


def _err(code, message, status, details=None):
    return {"success": False, "submitted": False, "error": {"code": code, "message": message, "status": status}}


def test_presets_and_overrides() -> None:
    icloud = pigeon_smtp.resolve_imap_smtp_settings({"email": "u@icloud.com", "provider": "icloud", "imap_password": "pw"})
    assert icloud["host"] == "smtp.mail.me.com" and icloud["port"] == 587 and icloud["use_tls"] is True and icloud["use_ssl"] is False
    with mock.patch.dict("os.environ", {"PIGEON_SMTP_HOST": "relay.internal", "PIGEON_SMTP_PORT": "587"}):
        ov = pigeon_smtp.resolve_imap_smtp_settings({"email": "a@example.org", "provider": "custom", "imap_host": "mail.example.org", "imap_password": "pw"})
        assert ov["host"] == "relay.internal" and ov["port"] == 587 and ov["use_tls"] is True and ov["use_ssl"] is False


def test_send_ssl_with_proxy_and_sent_append() -> None:
    sent_msgs, proxy_calls = [], []

    @contextlib.contextmanager
    def fake_proxy(url):
        proxy_calls.append(url)
        yield

    class FakeSmtpSsl:
        def __init__(self, host, port, timeout=30, context=None):
            self.args = (host, port, timeout)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, pw):
            assert user == "support@example.org" and pw == "s3cr3t"

        def send_message(self, msg):
            sent_msgs.append(msg)

    class FakeImap:
        sock = None

        def login(self, u, p):
            pass

        def append(self, folder, flags, dt, data):
            return ("OK", [b"ok"]) if folder == '"Sent Items"' else ("NO", [])

        def logout(self):
            pass

    acct = {"email": "support@example.org", "provider": "custom", "imap_host": "mail.example.org", "imap_password": "s3cr3t", "status": "active"}
    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", FakeSmtpSsl):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(
            acct, ["to@example.com"], "Hello", "Body",
            normalize_payload_fn=_norm, build_error_fn=_err,
            create_imap_connection_fn=lambda h, p, prx: FakeImap(),
            proxy_socket_context_fn=fake_proxy, proxy_url="socks5://127.0.0.1:1080",
        )
    assert code == 202 and res["success"] is True and res["transport"] == "smtp" and res["sent_saved"] is True
    assert proxy_calls == ["socks5://127.0.0.1:1080"] and len(sent_msgs) == 1
    assert sent_msgs[0]["From"] == "support@example.org" and sent_msgs[0]["Message-ID"]


def test_send_starttls_and_errors() -> None:
    events = []

    class FakeSmtp:
        def __init__(self, host, port, timeout=30):
            events.append(("init", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            events.append("ehlo")

        def starttls(self, context=None):
            events.append("starttls")

        def login(self, u, p):
            events.append(("login", u))

        def send_message(self, msg):
            events.append("send")

    acct_icloud = {"email": "u@icloud.com", "provider": "icloud", "imap_host": "imap.mail.me.com", "imap_password": "pw", "status": "active"}
    with mock.patch.object(pigeon_smtp.smtplib, "SMTP", FakeSmtp):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(
            acct_icloud, ["to@example.com"], "Sub", "Txt",
            normalize_payload_fn=_norm, build_error_fn=_err,
            create_imap_connection_fn=lambda *a: (_ for _ in ()).throw(OSError("imap down")),
        )
    assert code == 202 and res["sent_saved"] is False
    assert ("starttls" in events) and ("send" in events)

    acct_bad = {"email": "u@example.org", "provider": "custom", "imap_host": "mail.example.org", "imap_password": "TOPSECRET_VALUE", "status": "active"}
    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=smtplib.SMTPAuthenticationError(535, b"auth failed")):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(acct_bad, ["a@b.c"], "S", "B", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 401 and res["error"]["code"] == "SMTP_AUTH_FAILED"

    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=smtplib.SMTPException("leak TOPSECRET_VALUE here")):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(acct_bad, ["a@b.c"], "S", "B", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 500 and code != 502 and "TOPSECRET_VALUE" not in res["error"]["message"]

    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=smtplib.SMTPDataError(554, b"Message rejected")):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(acct_bad, ["a@b.c"], "S", "B", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 422 and "554 Message rejected" in res["error"]["message"]

    res, code = pigeon_smtp.send_imap_account_smtp_mail({**acct_bad, "status": "inactive"}, ["a@b.c"], "S", "B", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 400


def test_587_starttls_fallback() -> None:
    events = []

    class FakeStartTlsSmtp:
        def __init__(self, host, port, timeout=30):
            events.append(("smtp", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            events.append("ehlo")

        def starttls(self, context=None):
            events.append("starttls")

        def login(self, u, p):
            events.append(("login", u))

        def send_message(self, msg):
            events.append("send")

    acct = {"email": "u@example.org", "provider": "custom", "imap_host": "mail.example.org", "imap_password": "pw", "status": "active"}
    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=ConnectionRefusedError("465 closed")):
        with mock.patch.object(pigeon_smtp.smtplib, "SMTP", FakeStartTlsSmtp):
            res, code = pigeon_smtp.send_imap_account_smtp_mail(
                acct, ["to@example.com"], "Sub", "Txt",
                normalize_payload_fn=_norm, build_error_fn=_err,
                create_imap_connection_fn=lambda *a: (_ for _ in ()).throw(OSError("skip")),
            )
    assert code == 202 and res["success"] is True and ("smtp", "mail.example.org", 587) in events and "starttls" in events

    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=smtplib.SMTPAuthenticationError(535, b"bad")):
        with mock.patch.object(pigeon_smtp.smtplib, "SMTP", side_effect=AssertionError("must not fallback on auth failure")):
            res, code = pigeon_smtp.send_imap_account_smtp_mail(acct, ["to@example.com"], "Sub", "Txt", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 401 and res["error"]["code"] == "SMTP_AUTH_FAILED"

    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=smtplib.SMTPRecipientsRefused({"user11@aichorage.dpdns.org": (550, b"5.1.2 Mailbox does not exist.")})):
        with mock.patch.object(pigeon_smtp.smtplib, "SMTP", side_effect=AssertionError("must not fallback on recipient rejection")):
            res, code = pigeon_smtp.send_imap_account_smtp_mail(acct, ["user11@aichorage.dpdns.org"], "Sub", "Txt", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 422 and res["error"]["code"] == "SMTP_SEND_FAILED"
    assert "user11@aichorage.dpdns.org: 550 5.1.2 Mailbox does not exist." in res["error"]["message"]


def test_header_injection_and_imap_ssl_context() -> None:
    acct = {"email": "u@example.org", "provider": "custom", "imap_host": "mail.example.org", "imap_password": "pw", "status": "active"}
    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=AssertionError("must not connect on CRLF subject")):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(acct, ["to@example.com"], "Bad\r\nBcc: x@y.z", "Txt", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 400 and res["error"]["code"] == "SMTP_SEND_INVALID_REQUEST"

    with mock.patch.object(pigeon_smtp.smtplib, "SMTP_SSL", side_effect=AssertionError("must not connect on CRLF recipient")):
        res, code = pigeon_smtp.send_imap_account_smtp_mail(acct, ["to@example.com\r\nBcc: evil@x.y"], "Sub", "Txt", normalize_payload_fn=_norm, build_error_fn=_err)
    assert code == 400 and res["error"]["code"] == "SMTP_SEND_INVALID_REQUEST"

    captured: dict = {}

    class FakeImapSsl:
        sock = None

        def __init__(self, host, port, *, ssl_context=None, timeout=15):
            captured["ctx"] = ssl_context

        def login(self, u, p):
            pass

        def append(self, folder, flags, dt, data):
            return ("OK", [b"ok"])

        def logout(self):
            pass

    with mock.patch.object(pigeon_smtp.imaplib, "IMAP4_SSL", FakeImapSsl):
        assert pigeon_smtp.append_to_sent_folder(acct, b"Subject: ok\r\n\r\nhi") is True
    assert captured.get("ctx") is not None and captured["ctx"].verify_mode == ssl.CERT_REQUIRED


def main() -> int:
    test_presets_and_overrides()
    test_send_ssl_with_proxy_and_sent_append()
    test_send_starttls_and_errors()
    test_587_starttls_fallback()
    test_header_injection_and_imap_ssl_context()
    print("OK: pigeon SMTP unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
