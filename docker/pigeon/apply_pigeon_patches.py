#!/usr/bin/env python3
"""Apply minimal, idempotent pigeon compatibility patches to an outlookEmail tree."""
from __future__ import annotations

import argparse
from pathlib import Path


def _replace_once(path: Path, old: str, new: str, *, marker: str, check_only: bool, required: bool = True) -> bool:
    text = path.read_text(encoding='utf-8')
    if marker in text:
        return False
    if old not in text:
        if required:
            raise RuntimeError(f'Expected anchor not found in {path}: {old[:120]!r}')
        return False
    if text.count(old) != 1:
        raise RuntimeError(f'Anchor matched multiple times in {path}: {old[:120]!r}')
    if not check_only:
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
    return True


def patch_app(app_dir: Path, check_only: bool = False) -> None:
    # 1. Add Stalwart's "Junk Mail" folder name to default IMAP folder map & aliases
    bootstrap = app_dir / 'outlook_web/segments/01_bootstrap.py'
    _replace_once(
        bootstrap,
        '"junkemail": ["Junk", "Junk Email", "Spam", "SPAM", "Bulk Mail"],',
        '"junkemail": ["Junk", "Junk Mail", "Junk Email", "Spam", "SPAM", "Bulk Mail"],',
        marker='"Junk Mail"',
        check_only=check_only,
    )
    _replace_once(
        bootstrap,
        '"junkemail": {"junk", "junk email", "spam", "bulk mail", "垃圾邮件", "垃圾箱"},',
        '"junkemail": {"junk", "junk mail", "junk email", "spam", "bulk mail", "垃圾邮件", "垃圾箱"},',
        marker='"junk mail"',
        check_only=check_only,
    )
    _replace_once(
        bootstrap,
        "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\n",
        (
            "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\n"
            "app.config['SESSION_COOKIE_SECURE'] = os.getenv('SESSION_COOKIE_SECURE', '').strip().lower() in {'1', 'true', 'yes', 'on'}\n"
        ),
        marker='SESSION_COOKIE_SECURE',
        check_only=check_only,
    )

    # 2. Extend /api/outlook/send-mail (and add /api/mail/send alias) to support active IMAP accounts via SMTP
    routes_mail = app_dir / 'outlook_web/segments/05_routes_refresh_mail.py'
    _replace_once(
        routes_mail,
        "@app.route('/api/outlook/send-mail', methods=['POST'])",
        "@app.route('/api/mail/send', methods=['POST'])\n@app.route('/api/outlook/send-mail', methods=['POST'])",
        marker="@app.route('/api/mail/send', methods=['POST'])",
        check_only=check_only,
    )
    _replace_once(
        routes_mail,
        "    account_error = get_graph_send_mail_account_error(account)\n",
        (
            "    if str(account.get('account_type') or '').strip().lower() == 'imap':\n"
            "        from outlook_web.pigeon_smtp import send_imap_account_smtp_mail\n"
            "        result, status_code = send_imap_account_smtp_mail(\n"
            "            account,\n"
            "            data.get('recipients'),\n"
            "            data.get('subject'),\n"
            "            data.get('body'),\n"
            "            normalize_payload_fn=normalize_graph_send_mail_payload,\n"
            "            build_error_fn=build_graph_send_error_result,\n"
            "            create_imap_connection_fn=create_imap_connection,\n"
            "            proxy_socket_context_fn=proxy_socket_context,\n"
            "            proxy_url=get_account_proxy_url(account),\n"
            "        )\n"
            "        return jsonify(result), status_code\n\n"
            "    account_error = get_graph_send_mail_account_error(account)\n"
        ),
        marker='from outlook_web.pigeon_smtp import send_imap_account_smtp_mail',
        check_only=check_only,
    )
    _replace_once(
        routes_mail,
        "            '请选择有效的 Outlook 账号',",
        "            '请选择有效的邮箱账号',",
        marker="'请选择有效的邮箱账号'",
        check_only=check_only,
        required=False,
    )

    # 3. Allow Web UI Compose button ("写邮件") for active IMAP accounts too
    emails_js = app_dir / 'static/js/index/05-emails.js'
    _replace_once(
        emails_js,
        (
            "                || String(account?.account_type || '').toLowerCase() !== 'outlook'\n"
            "                || String(account?.provider || '').toLowerCase() !== 'outlook'\n"
            "                || String(account?.authorization_type || '').toLowerCase() === 'imap'\n"
            "                || String(account?.status || '').toLowerCase() !== 'active'\n"
            "            ) {\n"
            "                return null;\n"
            "            }\n"
            "            return { id: accountId, email: accountEmail };"
        ),
        (
            "                || String(account?.status || '').toLowerCase() !== 'active'\n"
            "            ) {\n"
            "                return null;\n"
            "            }\n"
            "            const accountType = String(account?.account_type || '').toLowerCase();\n"
            "            const provider = String(account?.provider || '').toLowerCase();\n"
            "            const authType = String(account?.authorization_type || '').toLowerCase();\n"
            "            if (accountType === 'imap') {\n"
            "                return { id: accountId, email: accountEmail, transport: 'smtp' };\n"
            "            }\n"
            "            if (accountType === 'outlook' && provider === 'outlook' && authType !== 'imap') {\n"
            "                return { id: accountId, email: accountEmail, transport: 'graph' };\n"
            "            }\n"
            "            return null;"
        ),
        marker="if (accountType === 'imap') {",
        check_only=check_only,
    )
    _replace_once(
        emails_js,
        "showToast('当前账号不支持 Graph 基础发信', 'error');",
        "showToast('当前账号不支持写邮件', 'error');",
        marker="showToast('当前账号不支持写邮件', 'error');",
        check_only=check_only,
        required=False,
    )
    _replace_once(
        emails_js,
        "                    showGraphSendMailFeedback('邮件已提交发送', 'success');\n                    showToast('邮件已提交发送', 'success');",
        "                    if (typeof invalidateEmailListCache === 'function' && graphSendMailAccountSnapshot?.email) {\n                        invalidateEmailListCache(graphSendMailAccountSnapshot.email);\n                    }\n                    showGraphSendMailFeedback('邮件已提交发送', 'success');\n                    showToast('邮件已提交发送', 'success');",
        marker="invalidateEmailListCache(graphSendMailAccountSnapshot.email)",
        check_only=check_only,
        required=False,
    )
    _replace_once(
        emails_js,
        "                message: String(error.message || '邮件提交失败，请检查收件人和账号状态后重试'),",
        "                message: String(error.message || (responseStatus >= 500 ? `邮件提交失败（HTTP ${responseStatus}），请检查发信服务状态后重试` : '邮件提交失败，请检查收件人和账号状态后重试')),",
        marker="responseStatus >= 500 ?",
        check_only=check_only,
        required=False,
    )

    # 4. Update Compose button title (best-effort, non-fatal if upstream wording changes)
    layout_html = app_dir / 'templates/partials/index/layout.html'
    _replace_once(
        layout_html,
        'title="以当前 Outlook 账号写邮件"',
        'title="以当前账号写邮件"',
        marker='title="以当前账号写邮件"',
        check_only=check_only,
        required=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--app-dir', type=Path, default=Path('/app'))
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    patch_app(args.app_dir, check_only=args.check)
    print(f"{'CHECKED' if args.check else 'PATCHED'} {args.app_dir}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
