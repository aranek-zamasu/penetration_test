"""nikto による Web サーバーの診断。"""
import json
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path

from ..models import Finding
from .web import is_open

NIKTO = os.environ.get("NIKTO_PATH", "/opt/nikto/program/nikto.pl")
HOSTS = Path("/etc/hosts")
MAX_MINUTES = 40
# HTTP の診断で確認済みのヘッダーは、重複して指摘しない
COVERED = re.compile(r"(strict-transport-security|x-content-type-options|x-frame-options|"
                     r"content-security-policy|referrer-policy|permissions-policy)", re.I)


@contextmanager
def pinned(domain, ip):
    """nikto が確認済みの IP にだけ接続するように、コンテナ内の hosts に固定する。"""
    original = HOSTS.read_text()
    HOSTS.write_text(f"{original.rstrip()}\n{ip} {domain}\n")
    try:
        yield
    finally:
        HOSTS.write_text(original)


def parse(data, result):
    hosts = data if isinstance(data, list) else [data]
    seen = set()
    for v in (v for h in hosts for v in h.get("vulnerabilities", [])):
        msg, url = v.get("msg", ""), v.get("url", "")
        key = f"{v.get('id')}-{url}"
        if key in seen or COVERED.search(msg):
            continue
        seen.add(key)
        refs = v.get("references") or ""
        refs = " ".join(refs) if isinstance(refs, list) else refs
        cves = [{"id": c} for c in sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", f"{refs} {msg}")))]
        old = re.match(r"([\w.-]+)/(\S+) appears to be outdated", msg)
        result.ng(f"{v.get('method', '')} {url}", Finding(
            key, "low", f"nikto の検出(要確認): {msg[:120]}",
            f"{v.get('method', '')} {url}: {msg} {refs}".strip(),
            "自動検出のため誤検出を含みます。該当の URL を開いて内容を確認する。",
            *(old.groups() if old else ("", "")), cves))
    if not seen:
        result.ok("nikto の検査", "確認が必要な項目は見つかりませんでした")


def nikto_percent(text):
    found = re.findall(r"\(~(\d+)% complete", text)
    return int(found[-1]) if found else None


def run(ctx, result):
    if is_open(ctx, 443):
        url = f"https://{ctx.domain}"
    elif is_open(ctx, 80):
        url = f"http://{ctx.domain}"
    else:
        result.info("nikto の検査", "80番と443番に接続できないため、確認する項目がありません")
        return
    with tempfile.TemporaryDirectory() as tmp, pinned(ctx.domain, ctx.ip):
        out = Path(tmp) / "result.json"
        # -ask no: 結果を外部に送信しない / -Tuning x6: サービス停止を狙う検査を除く
        _, text = ctx.run(["perl", NIKTO, "-host", url, "-Format", "json", "-output", str(out),
                           "-ask", "no", "-nocheck", "-nointeractive", "-Tuning", "x6",
                           "-Pause", "0.05", "-Display", "P", "-maxtime", f"{MAX_MINUTES}m"], (MAX_MINUTES + 5) * 60,
                          nikto_percent)
        try:
            data = json.loads(out.read_text("utf-8", "replace"))
        except (OSError, ValueError):
            raise RuntimeError("nikto の結果を読み取れませんでした: " + text[-300:].strip()) from None
    if not data:
        raise RuntimeError("nikto が対象に接続できませんでした: " + text[-300:].strip())
    parse(data, result)
    check_completion(text, result)


def check_completion(text, result):
    """途中で遮断された診断を「問題なし」と扱わない。"""
    m = re.search(r"(\d+) requests?: (\d+) error", text) or re.search(r"(\d+) requests.*?(\d+) errors?", text)
    if re.search(r"maximum execution time|maxtime", text, re.I):
        result.error("nikto の完了状況", f"{MAX_MINUTES} 分の上限に達しました")
    elif not m:
        result.error("nikto の完了状況", "最後まで完了したことを確認できませんでした")
    elif int(m[2]) > 5:
        result.error("nikto の完了状況", f"{m[1]} 件中 {m[2]} 件がエラーでした。途中で遮断された可能性があります")
    else:
        result.ok("nikto の完了状況", f"{m[1]} 件のリクエスト、エラー {m[2]} 件")
