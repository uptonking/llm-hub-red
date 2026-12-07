#!/usr/bin/env python3
"""SMTP direct-compose and Sent-folder APPEND support for IMAP accounts in pigeon."""
from __future__ import annotations

from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import imaplib
import os
import smtplib
import ssl
import time
from typing import Any, Callable, Dict, Optional, Tuple

SMTP_PROVIDER_PRESETS: Dict[str, Tuple[str, int, bool, bool]] = {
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


def resolve_imap_smtp_settings(account: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve SMTP connection parameters for an active IMAP account."""
    email_addr = str(account.get('email') or '').strip()
    if not email_addr or '@' not in email_addr:
        raise ValueError('发件邮箱地址无效')

    provider = str(account.get('provider') or '').strip().lower()
    imap_host = str(account.get('imap_host') or '').strip()
    password = str(account.get('imap_password') or '') or str(account.get('password') or '')
    if not password:
        raise ValueError('当前 IMAP 账号未配置可用密码')

    if provider in SMTP_PROVIDER_PRESETS:
        host, port, use_ssl, use_tls = SMTP_PROVIDER_PRESETS[provider]
    else:
        host = os.getenv('PIGEON_SMTP_HOST', '').strip() or imap_host
        port_raw = os.getenv('PIGEON_SMTP_PORT', '465').strip() or '465'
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

    if not host:
        raise ValueError('无法确定 SMTP 主机，请先为该账号配置 IMAP 主机')

    return {
        'host': host,
        'port': port,
        'use_ssl': use_ssl,
        'use_tls': use_tls,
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
    """Best-effort copy of the sent message into the IMAP Sent mailbox."""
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
            conn = imaplib.IMAP4_SSL(imap_host, imap_port, timeout=20)
        conn.login(email_addr, password)
        date_flag = imaplib.Time2Internaldate(time.time())
        for folder in SENT_FOLDER_CANDIDATES:
            try:
                status, _ = conn.append(folder, '(\\Seen)', date_flag, raw_bytes)
                if status == 'OK':
                    return True
            except Exception:
                continue
        return False
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass


def send_imap_account_smtp_mail(
    account: Dict[str, Any],
    recipients: Any,
    subject: Any,
    body: Any,
    *,
    normalize_payload_fn: Callable[[Any, Any, Any], Tuple[Optional[Dict[str, Any]], str]],
    build_error_fn: Callable[..., Dict[str, Any]],
    create_imap_connection_fn: Optional[Callable[..., Any]] = None,
    proxy_url: str = '',
) -> Tuple[Dict[str, Any], int]:
    """Send a plain-text email for an active IMAP account via authenticated SMTP."""
    if str(account.get('status') or '').strip().lower() != 'active':
        return build_error_fn('SMTP_SEND_UNSUPPORTED_ACCOUNT', '当前账号未启用，无法发信', 400), 400

    payload, validation_error = normalize_payload_fn(recipients, subject, body)
    if validation_error or not payload:
        return build_error_fn('SMTP_SEND_INVALID_REQUEST', validation_error or '请求参数无效', 400), 400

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
    try:
        if smtp_cfg['use_ssl']:
            with smtplib.SMTP_SSL(smtp_cfg['host'], smtp_cfg['port'], timeout=30, context=ctx) as client:
                client.login(smtp_cfg['username'], smtp_cfg['password'])
                client.send_message(msg)
        else:
            with smtplib.SMTP(smtp_cfg['host'], smtp_cfg['port'], timeout=30) as client:
                client.ehlo()
                if smtp_cfg['use_tls']:
                    client.starttls(context=ctx)
                    client.ehlo()
                client.login(smtp_cfg['username'], smtp_cfg['password'])
                client.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        return build_error_fn('SMTP_AUTH_FAILED', 'SMTP 认证失败，请检查邮箱密码或授权码', 401), 401
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        err_msg = f'{type(exc).__name__}: {exc}'
        err_msg = err_msg.replace(smtp_cfg['password'], '***')
        return build_error_fn('SMTP_SEND_FAILED', f'SMTP 发信失败: {err_msg[:240]}', 502), 502

    sent_saved = append_to_sent_folder(account, raw_bytes, create_imap_connection_fn, proxy_url)
    return {
        'success': True,
        'submitted': True,
        'transport': 'smtp',
        'message_id': msg['Message-ID'],
        'sent_saved': sent_saved,
    }, 202
