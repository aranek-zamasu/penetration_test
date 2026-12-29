"""DNS とメール送信元認証の確認。対象サーバーには接続しない。"""
import re

import dns.exception

from ..models import Finding
from ..ownership import fresh_txt, query

DKIM_SELECTORS = ["default", "mail", "dkim", "selector1", "selector2", "s1", "s2", "k1", "google"]
STRONG = ("quarantine", "reject")


def run(ctx, result):
    checks = (("MX", _mx), ("SPF", _spf), ("DMARC", _dmarc), ("DKIM", _dkim),
              ("CAA", _caa), ("DNSSEC", _dnssec), ("関連サブドメイン", _subdomains))
    for i, (name, check) in enumerate(checks):
        ctx.check_cancel()
        ctx.progress(i * 100 / len(checks))
        try:
            check(ctx.domain, ctx, result)
        except dns.exception.DNSException as e:
            # 障害を「未設定」と誤判定しない
            result.error(name, f"DNS の問い合わせに失敗しました({type(e).__name__})")


def _log(result, name, rdtype, records):
    result.raw += f"{name} {rdtype}: {records or '(なし)'}\n"


def _mx(domain, ctx, result):
    mx = query(domain, "MX")
    _log(result, domain, "MX", mx)
    result.info("MX", ", ".join(mx) or "なし(メールを受信しないドメイン)")


def _spf(domain, ctx, result):
    records = [r for r in query(domain, "TXT") if r.lower().split(" ")[0] == "v=spf1"]
    _log(result, domain, "SPF", records)
    if not records:
        result.ng("SPF", Finding(
            "spf-missing", "medium", "SPF が未設定", "送信を許可するサーバーが宣言されていません。",
            "TXT レコードに `v=spf1 mx -all` のように登録する。メールを送らないなら `v=spf1 -all` とする。"))
        return
    if len(records) > 1:
        result.ng("SPF", Finding(
            "spf-multiple", "medium", "SPF レコードが複数ある",
            "複数あると受信側でエラーになり、SPF が機能しません。", "1つのレコードにまとめる。"))
        return
    terms = records[0].lower().split()
    if "+all" in terms or "all" in terms:
        result.ng("SPF", Finding(
            "spf-pass-all", "high", "SPF がすべての送信元を許可している", records[0], "末尾を `-all` にする。"))
    elif "~all" in terms or "?all" in terms:
        result.ng("SPF", Finding(
            "spf-soft", "low", "SPF の末尾が拒否設定(-all)になっていない", records[0],
            "正規の送信元がすべて含まれていることを確認してから `-all` にする。"))
    elif "-all" in terms or any(t.startswith("redirect=") for t in terms):
        result.ok("SPF", records[0])
    else:
        result.ng("SPF", Finding(
            "spf-no-all", "low", "SPF に all の指定がない", records[0], "末尾に `-all` を追加する。"))


def find_dmarc(domain):
    """適用される DMARC を (レコード名, レコード) で返す。サブドメインでは親ドメインの設定が適用される。"""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = "_dmarc." + ".".join(labels[i:])
        for r in fresh_txt(domain, name):
            if r.lower().startswith("v=dmarc1"):
                return name, r
    return None, None


def _policy(domain, name, record):
    tags = {k.strip().lower(): v.strip().lower() for k, v in (p.split("=", 1) for p in record.split(";") if "=" in p)}
    policy = tags.get("p", "")
    return policy if name == f"_dmarc.{domain}" else tags.get("sp", policy)


def _dmarc(domain, ctx, result):
    name, record = find_dmarc(domain)
    _log(result, name or f"_dmarc.{domain}", "TXT", record)
    if not record:
        result.ng("DMARC", Finding(
            "dmarc-missing", "high", "DMARC が未設定",
            "このドメインを騙るなりすましメールを、受信側が拒否できません。",
            "`_dmarc` に `v=DMARC1; p=none; rua=mailto:...` を登録し、レポートを確認しながら "
            "`p=quarantine`、`p=reject` へ強める。"))
        return
    policy = _policy(domain, name, record)
    if policy in STRONG:
        result.ok("DMARC", record)
    else:
        result.ng("DMARC", Finding(
            "dmarc-none", "medium", "DMARC が監視のみ(p=none)", record,
            "レポートで正規のメールへの影響がないことを確認し、`p=quarantine` か `p=reject` にする。"))


def parse_selectors(text):
    """入力をセレクターの一覧にする。`mail._domainkey.example.com` の形も受け付ける。"""
    names = []
    for part in re.split(r"[\s,、]+", text.strip().lower()):
        name = part.split("._domainkey")[0].strip(".")
        if not name:
            continue
        if len(name) > 100 or not re.fullmatch(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*", name):
            raise ValueError(f"セレクターの形式が正しくありません: {part[:60]}")
        if name not in names:
            names.append(name)
    if len(names) > 10:
        raise ValueError("セレクターは10個まで指定できます")
    return names


def dkim_status(records):
    """TXT レコードから DKIM の公開鍵の状態を (ok / revoked / missing) で返す。"""
    for r in records:
        if m := re.search(r"(?:^|;)\s*p\s*=\s*([A-Za-z0-9+/=\s]*)", r):
            return "ok" if m[1].strip() else "revoked"
    return "missing"


def check_mail(domain, selectors):
    """画面からすぐに確認するための結果を返す。"""
    rows = []
    for s in selectors:
        records = fresh_txt(domain, f"{s}._domainkey.{domain}")
        status = dkim_status(records)
        rows.append({"kind": "DKIM", "name": f"{s}._domainkey.{domain}", "good": status == "ok", "records": records,
                     "result": {"ok": "公開鍵あり", "revoked": "失効(p= が空)", "missing": "公開鍵なし"}[status]})
    name, record = find_dmarc(domain)
    policy = _policy(domain, name, record) if record else ""
    rows.append({"kind": "DMARC", "name": name or f"_dmarc.{domain}", "good": policy in STRONG,
                 "records": [record] if record else [],
                 "result": "未設定" if not record else f"設定あり(適用される方針: {policy or '不明'})"})
    return rows


def _dkim(domain, ctx, result):
    for s in ctx.selectors:
        ctx.check_cancel()
        name = f"DKIM({s})"
        records = fresh_txt(domain, f"{s}._domainkey.{domain}")
        _log(result, f"{s}._domainkey.{domain}", "TXT", records)
        status = dkim_status(records)
        if status == "ok":
            result.ok(name, "公開鍵を確認しました")
        else:
            result.ng(name, Finding(
                f"dkim-missing-{s}", "medium", f"指定したセレクター「{s}」に有効な DKIM の公開鍵がない",
                ("公開鍵が失効しています(`p=` が空)。" if status == "revoked"
                 else f"`{s}._domainkey.{domain}` に公開鍵がありません。") +
                "このセレクターで署名したメールは、受信側で DKIM の検証に失敗します。",
                "メールサーバーで使っているセレクターと鍵を確認し、公開鍵を DNS に登録する。"))
    if ctx.selectors:
        return
    found = []
    for s in DKIM_SELECTORS:
        ctx.check_cancel()
        if dkim_status(query(f"{s}._domainkey.{domain}", "TXT")) == "ok":
            found.append(s)
    _log(result, domain, "DKIM", found)
    if found:
        result.ok("DKIM", "公開鍵があるセレクター: " + ", ".join(found))
    else:
        result.ng("DKIM", Finding(
            "dkim-not-found", "low", "DKIM の公開鍵が見つからない(要確認)",
            "よく使われるセレクター名だけを調べました(" + ", ".join(DKIM_SELECTORS) + ")。"
            "別の名前で運用している場合は、ドメインの画面でセレクターを指定すると確認できます。",
            "未導入なら OpenDKIM などで署名を設定し、`<セレクター>._domainkey` に公開鍵を登録する。"))


def _caa(domain, ctx, result):
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        records = query(name, "CAA")
        _log(result, name, "CAA", records)
        if records:
            result.ok("CAA", ", ".join(records))
            return
    result.ng("CAA", Finding(
        "caa-missing", "low", "CAA レコードが未設定", "どの認証局でも、このドメインの証明書を発行できます。",
        "利用中の認証局だけを許可する。例: `0 issue \"letsencrypt.org\"`"))


def _dnssec(domain, ctx, result):
    keys = query(domain, "DNSKEY")
    _log(result, domain, "DNSKEY", keys)
    result.info("DNSSEC", "DNSKEY があります" if keys else "未設定です(対応は DNS 事業者とレジストラによります)")


def _subdomains(domain, ctx, result):
    others = []
    for sub in ("www", "mail"):
        ips = query(f"{sub}.{domain}", "A")
        _log(result, f"{sub}.{domain}", "A", ips)
        if ips and ctx.ip not in ips:
            others.append(f"{sub} → {', '.join(ips)}")
    result.info("関連サブドメイン", "別の IP を指しています(診断対象外。今も契約中か確認してください): "
                + "; ".join(others) if others else "www と mail に、別の IP を指すものはありません")
