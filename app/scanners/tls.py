"""testssl による TLS の診断。"""
import json
import re
import tempfile
from pathlib import Path

from ..models import Finding
from .web import is_open

DIRECT = (443, 465, 993, 995, 8443)
STARTTLS = {587: "smtp", 143: "imap", 110: "pop3"}
SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
TITLES = {
    "SSLv2": "SSLv2 が有効", "SSLv3": "SSLv3 が有効", "TLS1": "TLS 1.0 が有効", "TLS1_1": "TLS 1.1 が有効",
    "TLS1_2": "TLS 1.2 の設定に問題がある", "TLS1_3": "TLS 1.3 の設定に問題がある",
    "cert_trust": "証明書の名前が一致しない", "cert_subjectAltName": "証明書に SAN がない",
    "cert_revocation": "証明書の失効を確認する手段がない", "cert_chain_of_trust": "証明書チェーンを検証できない",
    "cert_expirationStatus": "証明書の期限に問題がある", "BEAST": "BEAST 攻撃の対象になる",
    "LUCKY13": "LUCKY13 攻撃の対象になる可能性がある", "BREACH": "BREACH 攻撃の対象になる可能性がある",
    "heartbleed": "Heartbleed の脆弱性がある", "ROBOT": "ROBOT の脆弱性がある",
    "SWEET32": "SWEET32 攻撃の対象になる", "POODLE_SSL": "POODLE の脆弱性がある",
    "secure_client_renego": "クライアントからの再ネゴシエーションを許可している",
}
# ほかの診断や項目と内容が重なるもの
DUPLICATES = {"DNS_CAArecord", "cert_notAfter"}
FIXES = {
    "protocol": "TLS 1.2 以上だけを有効にする。Apache は `SSLProtocol -all +TLSv1.2 +TLSv1.3`、"
                "Postfix は `smtpd_tls_protocols = >=TLSv1.2` と `smtpd_tls_mandatory_protocols = >=TLSv1.2`、"
                "Dovecot は `ssl_min_protocol = TLSv1.2`。",
    "cert": "このホスト名を含む証明書を発行し直し、中間証明書と自動更新の設定も確認する。",
    "other": "TLS ライブラリを更新し、古い暗号方式を無効にする。",
}


def parse(items, port, result):
    """testssl の JSON を指摘に変換する。診断を完了できた場合に True を返す。"""
    count, useful = 0, False
    for item in items:
        sev, ident = item.get("severity", ""), item.get("id", "")
        if ident == "scanProblem" or sev == "FATAL":
            result.error(f"{port}番の TLS", item.get("finding", "")[:300])
            return False
        useful = useful or ident in ("TLS1_2", "TLS1_3")
        if sev not in SEVERITY:
            continue
        base = re.sub(r"[ _]?<.*?>", "", ident)
        if base in DUPLICATES:
            continue
        count += 1
        kind = ("protocol" if base.startswith(("SSLv", "TLS1")) or base == "BEAST"
                else "cert" if base.startswith("cert") else "other")
        cve = [{"id": c} for c in item.get("cve", "").split()]
        title = TITLES.get(base, TITLES.get(base.split("_")[0], f"TLS の問題({base})"))
        result.ng(f"{port}番: {base}", Finding(
            f"{port}-{base}", SEVERITY[sev], f"{port}番: {title}", item.get("finding", ""), FIXES[kind], cves=cve))
    if not useful:
        result.error(f"{port}番の TLS", "プロトコルの診断結果が得られませんでした")
        return False
    if not count:
        result.ok(f"{port}番の TLS", "問題は見つかりませんでした")
    return True


# testssl の見出しと、そこに達したときの進捗(%)の目安
STAGES = (("Testing protocols", 5), ("Testing server defaults", 20), ("Testing vulnerabilities", 40))


def testssl_percent(text):
    done = 0
    for heading, percent in STAGES:
        if heading in text:
            done = percent
    if done == 40:
        # 脆弱性の検査は20項目ほどあり、1項目につき1行以上出力される
        done += min(55, text.split("Testing vulnerabilities", 1)[1].count("(CVE-") * 3)
    return done


def run(ctx, result):
    targets = [p for p in (*DIRECT, *STARTTLS) if is_open(ctx, p)]
    if not targets:
        result.info("TLS", "TLS を使うポートが開いていないため、確認する項目がありません")
    for i, port in enumerate(targets):
        ctx.progress(i * 100 / len(targets))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "result.json"
            args = ["testssl", "--quiet", "--color", "0", "--warnings", "batch", "--ip", ctx.ip,
                    "--connect-timeout", "10", "--openssl-timeout", "10", "--jsonfile", str(out),
                    "-p", "-S", "-U"]
            if port in STARTTLS:
                args += ["-t", STARTTLS[port]]
            try:
                ctx.run([*args, f"{ctx.domain}:{port}"], 900,
                        lambda t, i=i: (i * 100 + testssl_percent(t)) / len(targets))
                parse(json.loads(out.read_text("utf-8", "replace")), port, result)
            except (OSError, ValueError) as e:
                result.error(f"{port}番の TLS", f"結果を読み取れませんでした({type(e).__name__})")
