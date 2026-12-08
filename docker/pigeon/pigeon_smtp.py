#!/usr/bin/env python3
"""SMTP direct-compose and Sent-folder APPEND support for IMAP accounts in pigeon."""
from __future__ import annotations

import contextlib
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import imaplib
import logging
import os
import smtplib
import ssl
import time
from typing import Any, Callable, Dict, Optional, Tuple

LOGGER = logging.getLogger(__name__)

SMTP_PROVIDER_PRESETS: Dict[str, Tuple[str, int, bool, bool]] = {
    'icloud': ('smtp.mail.me.com', 587, False, True),
    'qq': ('smtp.qq.com', 465, True, False),
    'gmail': ('smtp.gmail.com', 465, True, False),
    '163': ('smtp.163.com', 465, True, False),
    '126': ('smtp.126.com', 465, True, False),
    'yahoo': ('smtp.mail.yahoo.com', 465, True, False),
    'aliyun': ('smtp.aliyun.com', 465, True, False),
}

SENT_FOLDER_CANDIDATES = ('"Sent Items"', 'Sent', '"Sent Messages"', '"Sent Mail"')


def _parse_bool_env(name: str) -> Optional[bool]:
    raw = os.getenv(name, '').strip().lower()
    if not raw:
        return None
    if raw in {'1', 'true', 'yes', 'on'}:
        return True
    if raw in {'0', 'false', 'no', 'off'}:
        return False
    return None


def _decode_smtp_bytes(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode('utf-8', errors='replace')
    return str(value or '')


def _format_smtp_error(exc: BaseException, secret: str) -> str:
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        parts = []
        for rcpt, (code, msg) in exc.recipients.items():
            parts.append(f'{rcpt}: {code} {_decode_smtp_bytes(msg).strip()}'.strip())
        detail = f"SMTPRecipientsRefused: {'; '.join(parts)}" if parts else 'SMTPRecipientsRefused'
    elif isinstance(exc, smtplib.SMTPResponseException):
        detail = f'{type(exc).__name__}: {exc.smtp_code} {_decode_smtp_bytes(exc.smtp_error).strip()}'.strip()
    else:
        detail = f'{type(exc).__name__}: {exc}'
    cleaned = detail.replace('\r', ' ').replace('\n', ' ').strip()
    if secret:
        cleaned = cleaned.replace(secret, '***')
    return cleaned


def resolve_imap_smtp_settings(account: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve SMTP connection parameters for an active IMAP account."""
    email_addr = str(account.get('email') or '').strip()
    if not email_addr or '@' not in email_addr or any(ch in email_addr for ch in ('\r', '\n')):
        raise ValueError('发件邮箱地址无效')

    provider = str(account.get('provider') or '').strip().lower()
    imap_host = str(account.get('imap_host') or '').strip()
    password = str(account.get('imap_password') or '') or str(account.get('password') or '')
    if not password:
        raise ValueError('当前 IMAP 账号未配置可用密码')

    allow_587_fallback = False
    if provider in SMTP_PROVIDER_PRESETS:
        host, port, use_ssl, use_tls = SMTP_PROVIDER_PRESETS[provider]
    else:
        host = os.getenv('PIGEON_SMTP_HOST', '').strip() or imap_host
        port_env = os.getenv('PIGEON_SMTP_PORT', '').strip()
        port_raw = port_env or '465'
        try:
            port = int(port_raw)
        except ValueError as exc:
            raise ValueError(f'无效的 SMTP 端口: {port_raw}') from exc
        if port < 1 or port > 65535:
            raise ValueError(f'无效的 SMTP 端口: {port}')
        ssl_override = _parse_bool_env('PIGEON_SMTP_USE_SSL')
        tls_override = _parse_bool_env('PIGEON_SMTP_USE_TLS')
        use_ssl = (port == 465) if ssl_override is None else ssl_override
        use_tls = (port == 587 or not use_ssl) if tls_override is None else tls_override
        allow_587_fallback = (not port_env and ssl_override is None and tls_override is None and port == 465)

    if not host:
        raise ValueError('无法确定 SMTP 主机，请先为该账号配置 IMAP 主机')

    return {
        'host': host,
        'port': port,
        'use_ssl': use_ssl,
        'use_tls': use_tls,
        'allow_587_fallback': allow_587_fallback,
        'username': email_addr,
        'password': password,
        'from_email': email_addr,
    }


def append_to_sent_folder(
    account: Dict[str, Any],
    raw_bytes: bytes,
    create_imap_connection_fn: Optional[Callable[..., Any]] = None,
    proxy_url: str = '',
) -> bool:
    """Best-effort copy of the sent message into the IMAP Sent mailbox (bounded to 15s)."""
    email_addr = str(account.get('email') or '').strip()
    imap_host = str(account.get('imap_host') or '').strip()
    imap_port = int(account.get('imap_port') or 993)
    password = str(account.get('imap_password') or '') or str(account.get('password') or '')
    if not email_addr or not imap_host or not password:
        return False

    conn = None
    try:
        if create_imap_connection_fn is not None:
            conn = create_imap_connection_fn(imap_host, imap_port, proxy_url)
        else:
            conn = imaplib.IMAP4_SSL(imap_host, imap_port, ssl_context=ssl.create_default_context(), timeout=15)
        sock = getattr(conn, 'sock', None)
        if sock is not None:
            cur_timeout = sock.gettimeout()
            sock.settimeout(min(cur_timeout, 15) if cur_timeout is not None else 15)
        conn.login(email_addr, password)
        date_flag = imaplib.Time2Internaldate(time.time())
        for folder in SENT_FOLDER_CANDIDATES:
            try:
                status, _ = conn.append(folder, '(\\Seen)', date_flag, raw_bytes)
                if status == 'OK':
                    return True
            except Exception:
                continue
        LOGGER.warning('[pigeon-smtp] Sent folder APPEND skipped for %s (no matching Sent mailbox)', email_addr)
        return False
    except Exception as exc:
        LOGGER.warning('[pigeon-smtp] Sent folder APPEND failed for %s: %s', email_addr, type(exc).__name__)
        return False
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass


def _deliver_smtp(
    host: str,
    port: int,
    use_ssl: bool,
    use_tls: bool,
    username: str,
    password: str,
    msg: EmailMessage,
    ctx: ssl.SSLContext,
) -> None:
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=30, context=ctx) as client:
            client.login(username, password)
            client.send_message(msg)
        return
    with smtplib.SMTP(host, port, timeout=30) as client:
        client.ehlo()
        if use_tls:
            client.starttls(context=ctx)
            client.ehlo()
        client.login(username, password)
        client.send_message(msg)


def send_imap_account_smtp_mail(
    account: Dict[str, Any],
    recipients: Any,
    subject: Any,
    body: Any,
    *,
    normalize_payload_fn: Callable[[Any, Any, Any], Tuple[Optional[Dict[str, Any]], str]],
    build_error_fn: Callable[..., Dict[str, Any]],
    create_imap_connection_fn: Optional[Callable[..., Any]] = None,
    proxy_socket_context_fn: Optional[Callable[[str], Any]] = None,
    proxy_url: str = '',
) -> Tuple[Dict[str, Any], int]:
    """Send a plain-text email for an active IMAP account via authenticated SMTP."""
    if str(account.get('status') or '').strip().lower() != 'active':
        return build_error_fn('SMTP_SEND_UNSUPPORTED_ACCOUNT', '当前账号未启用，无法发信', 400), 400

    payload, validation_error = normalize_payload_fn(recipients, subject, body)
    if validation_error or not payload:
        return build_error_fn('SMTP_SEND_INVALID_REQUEST', validation_error or '请求参数无效', 400), 400
    if any(ch in str(payload.get('subject') or '') for ch in ('\r', '\n')):
        return build_error_fn('SMTP_SEND_INVALID_REQUEST', '邮件主题不能包含换行符', 400), 400
    if any(any(ch in str(r) for ch in ('\r', '\n')) for r in payload['recipients']):
        return build_error_fn('SMTP_SEND_INVALID_REQUEST', '收件人地址不能包含换行符', 400), 400

    try:
        smtp_cfg = resolve_imap_smtp_settings(account)
    except ValueError as exc:
        return build_error_fn('SMTP_SEND_CONFIG_ERROR', str(exc), 400), 400

    from_email = smtp_cfg['from_email']
    from_domain = from_email.rsplit('@', 1)[-1]
    msg = EmailMessage()
    msg['From'] = from_email
    msg['To'] = ', '.join(payload['recipients'])
    msg['Subject'] = payload['subject']
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=from_domain)
    msg.set_content(payload['body'], subtype='plain', charset='utf-8')
    raw_bytes = msg.as_bytes()

    ctx = ssl.create_default_context()
    sock_ctx = proxy_socket_context_fn(proxy_url) if (proxy_socket_context_fn and proxy_url) else contextlib.nullcontext()
    used_port = smtp_cfg['port']
    try:
        with sock_ctx:
            try:
                _deliver_smtp(
                    smtp_cfg['host'], smtp_cfg['port'], smtp_cfg['use_ssl'], smtp_cfg['use_tls'],
                    smtp_cfg['username'], smtp_cfg['password'], msg, ctx,
                )
            except (OSError, ssl.SSLError) as exc:
                # Note: smtplib.SMTPException inherits from OSError; only retry :587 on transport/TLS/connect errors.
                if not smtp_cfg['allow_587_fallback'] or (
                    isinstance(exc, smtplib.SMTPException) and not isinstance(exc, smtplib.SMTPConnectError)
                ):
                    raise
                LOGGER.info('[pigeon-smtp] retrying %s via STARTTLS :587 after :465 connect/TLS failure', smtp_cfg['host'])
                used_port = 587
                _deliver_smtp(
                    smtp_cfg['host'], 587, False, True,
                    smtp_cfg['username'], smtp_cfg['password'], msg, ctx,
                )
    except smtplib.SMTPAuthenticationError:
        LOGGER.warning('[pigeon-smtp] auth failed for %s via %s:%s', from_email, smtp_cfg['host'], used_port)
        return build_error_fn('SMTP_AUTH_FAILED', 'SMTP 认证失败，请检查邮箱密码或授权码', 401), 401
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        err_msg = _format_smtp_error(exc, smtp_cfg['password'])
        is_rejection = isinstance(
            exc,
            (smtplib.SMTPRecipientsRefused, smtplib.SMTPResponseException, smtplib.SMTPNotSupportedError),
        ) and not isinstance(exc, smtplib.SMTPConnectError)
        http_status = 422 if is_rejection else 500
        LOGGER.warning('[pigeon-smtp] send failed for %s via %s:%s (%s)', from_email, smtp_cfg['host'], used_port, err_msg[:180])
        return build_error_fn('SMTP_SEND_FAILED', f'SMTP 发信失败: {err_msg[:240]}', http_status), http_status

    sent_saved = append_to_sent_folder(account, raw_bytes, create_imap_connection_fn, proxy_url)
    LOGGER.info(
        '[pigeon-smtp] sent %s -> %d recipient(s) via %s:%s sent_saved=%s',
        from_email, len(payload['recipients']), smtp_cfg['host'], used_port, sent_saved,
    )
    return {
        'success': True,
        'submitted': True,
        'transport': 'smtp',
        'message_id': msg['Message-ID'],
        'sent_saved': sent_saved,
    }, 202
