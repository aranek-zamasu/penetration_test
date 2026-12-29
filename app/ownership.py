"""ドメイン名の検証と、DNS の TXT レコードによる所有確認。"""
import ipaddress
import re
import secrets
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

PREFIX = "selfscan-verify="
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def new_token():
    return secrets.token_hex(16)


def normalize_domain(text):
    """入力をドメイン名に正規化する。URL や IP アドレスは受け付けない。"""
    text = text.strip().rstrip(".").lower()
    try:
        name = text.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("ドメイン名の形式が正しくありません") from None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels):
        raise ValueError("ドメイン名の形式が正しくありません(例: example.com)")
    if labels[-1].isdigit():
        raise ValueError("IPアドレスは指定できません")
    return name


def _resolver():
    r = dns.resolver.Resolver()
    r.lifetime = 8
    return r


def query(name, rdtype):
    """レコードを文字列のリストで返す。存在しなければ空。障害時は例外を送出する。"""
    try:
        answer = _resolver().resolve(name, rdtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    if rdtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    return [r.to_text() for r in answer]


def nameservers(domain):
    """ドメインを管理しているネームサーバーの一覧を返す。"""
    zone = dns.resolver.zone_for_name(domain, resolver=_resolver())
    return sorted(ns.rstrip(".").lower() for ns in query(zone, "NS"))


def ask(ns, domain):
    """1台の管理ネームサーバーへ直接問い合わせる(キャッシュの影響を避ける)。"""
    answer = {"ns": ns, "ip": "", "records": [], "error": ""}
    try:
        ips = query(ns, "A")
        if not ips:
            answer["error"] = "IPv4 アドレスがありません"
            return answer
        answer["ip"] = ips[0]
        reply, _ = dns.query.udp_with_fallback(dns.message.make_query(domain, "TXT"), ips[0], timeout=5)
        if not reply.flags & dns.flags.AA:
            answer["error"] = "管理サーバーとしての応答ではありません"
            return answer
        answer["records"] = [b"".join(r.strings).decode("utf-8", "replace")
                             for rrset in reply.answer if rrset.rdtype == dns.rdatatype.TXT for r in rrset]
    except (dns.exception.DNSException, OSError) as e:
        answer["error"] = f"応答がありません({type(e).__name__})"
    return answer


def inspect(domain, token, nameserver=""):
    """所有確認の結果を (成否, 説明, サーバーごとの応答) で返す。

    nameserver を指定した場合も、ドメインに登録されたサーバーでなければ使わない。
    任意のサーバーを認めると、所有確認を偽装できるため。
    """
    try:
        servers = nameservers(domain)
    except (dns.exception.DNSException, OSError) as e:
        return False, f"管理ネームサーバーを調べられませんでした({type(e).__name__})", []
    if nameserver:
        if nameserver not in servers:
            return False, f"{nameserver} は、このドメインの管理ネームサーバーではありません", []
        servers = [nameserver]
    if not servers:
        return False, "管理ネームサーバーが見つかりません", []
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda ns: ask(ns, domain), servers))
    for a in answers:
        a["match"] = PREFIX + token in (r.strip() for r in a["records"])
    matched = [a["ns"] for a in answers if a["match"]]
    if matched:
        return True, f"{'、'.join(matched)} で TXT レコードを確認しました", answers
    if all(a["error"] for a in answers):
        return False, "管理ネームサーバーから有効な応答がありませんでした", answers
    return False, ("TXT レコードが見つかりません。追加した直後は、管理ネームサーバーに反映されるまで"
                   "数分から1時間ほどかかることがあります"), answers


def verify(domain, token, nameserver=""):
    """所有確認の結果を (成否, 説明) で返す。"""
    return inspect(domain, token, nameserver)[:2]


def fresh_txt(domain, name):
    """name の TXT レコードを、domain の管理ネームサーバーから直接取得する。

    登録した直後でも、キャッシュの影響で「なし」と判定しないため。別のゾーンに置かれている場合
    (CNAME など)に備え、見つからなければ通常の問い合わせも行う。
    """
    try:
        with ThreadPoolExecutor(8) as pool:
            for answer in pool.map(lambda ns: ask(ns, name), nameservers(domain)):
                if answer["records"]:
                    return answer["records"]
    except (dns.exception.DNSException, OSError):
        pass
    return query(name, "TXT")


def public_ips(domain):
    """診断できるグローバル IPv4 アドレスだけを返す。"""
    return sorted(ip for ip in query(domain, "A") if ipaddress.ip_address(ip).is_global)
