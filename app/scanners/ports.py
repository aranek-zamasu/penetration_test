"""nmap によるポートスキャンと、開いているポートのリスク評価。"""
import re
import smtplib
import socket
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from ..models import Check, Finding

# 文書用に予約されたアドレスで、どのサーバーにも届かない(RFC 5737)
CONTROL_IP = "192.0.2.1"

UDP_PORTS = "53,67,69,111,123,137,161,389,443,500,514,520,623,1194,1701,1900,3478,4500,5060,5353,11211,51820"

# ポート: (重要度, リスク, 対策)。重要度が info のものは指摘にせず、確認項目に説明だけを載せる
RESTRICT = "外部に公開する必要がなければ閉じるか、接続元 IP を制限する(VPN や SSH トンネル経由にする)。"
RISKS = {
    ("tcp", 21): ("medium", "FTP は認証情報とデータを平文で送ります。", "SFTP か FTPS に切り替える。"),
    ("tcp", 22): ("info", "総当たり攻撃の対象になります。鍵認証のみにし、fail2ban などで制限してください。", ""),
    ("tcp", 23): ("high", "Telnet は認証情報を平文で送ります。", "停止して SSH を使う。"),
    ("tcp", 25): ("info", "オープンリレーになっていないか、別途確認してください。", ""),
    ("tcp", 80): ("info", "通信が平文です。HTTPS へリダイレクトしてください。", ""),
    ("tcp", 110): ("low", "POP3 は STARTTLS を強制しないと認証情報が平文で流れます。", "995番(POP3S)だけにする。"),
    ("tcp", 111): ("medium", "rpcbind から内部サービスの情報が漏れるおそれがあります。", RESTRICT),
    ("tcp", 143): ("low", "IMAP は STARTTLS を強制しないと認証情報が平文で流れます。", "993番(IMAPS)だけにする。"),
    ("tcp", 443): ("info", "Web アプリの脆弱性と TLS の設定が主なリスクです。", ""),
    ("tcp", 445): ("high", "SMB はマルウェアの侵入経路としてよく狙われます。", RESTRICT),
    ("tcp", 465): ("info", "SMTP 認証の総当たりの対象になります。fail2ban などで制限してください。", ""),
    ("tcp", 587): ("info", "SMTP 認証の総当たりの対象になります。fail2ban などで制限してください。", ""),
    ("tcp", 993): ("info", "IMAP 認証の総当たりの対象になります。fail2ban などで制限してください。", ""),
    ("tcp", 995): ("info", "POP3 認証の総当たりの対象になります。fail2ban などで制限してください。", ""),
    ("tcp", 1433): ("high", "データベース(SQL Server)が外部に公開されています。", RESTRICT),
    ("tcp", 2049): ("high", "NFS が外部に公開されています。", RESTRICT),
    ("tcp", 2375): ("high", "Docker API は、認証なしで管理者権限を奪われるおそれがあります。", RESTRICT),
    ("tcp", 3306): ("high", "データベース(MySQL/MariaDB)が外部に公開されています。", RESTRICT),
    ("tcp", 3389): ("high", "リモートデスクトップは総当たりや脆弱性攻撃の標的になります。", RESTRICT),
    ("tcp", 5432): ("high", "データベース(PostgreSQL)が外部に公開されています。", RESTRICT),
    ("tcp", 5900): ("high", "VNC は認証と暗号化が弱い構成が多く、標的になります。", RESTRICT),
    ("tcp", 6379): ("high", "Redis は、認証なしで操作されるおそれがあります。", RESTRICT),
    ("tcp", 9200): ("high", "Elasticsearch のデータが外部から読まれるおそれがあります。", RESTRICT),
    ("tcp", 10050): ("medium", "Zabbix エージェントが外部に公開されています。", RESTRICT),
    ("tcp", 11211): ("high", "memcached のデータ漏えいや、DDoS の踏み台のおそれがあります。", RESTRICT),
    ("tcp", 27017): ("high", "データベース(MongoDB)が外部に公開されています。", RESTRICT),
    ("udp", 53): ("medium", "外部からの再帰問い合わせに応じると、DDoS の踏み台になります。", "再帰問い合わせを内部だけに制限する。"),
    ("udp", 69): ("high", "TFTP には認証がありません。", RESTRICT),
    ("udp", 111): ("medium", "rpcbind は DDoS の踏み台になるおそれがあります。", RESTRICT),
    ("udp", 123): ("low", "設定によっては NTP 増幅攻撃の踏み台になります。", "外部からの問い合わせを制限する。"),
    ("udp", 137): ("medium", "NetBIOS からホスト情報が漏れるおそれがあります。", RESTRICT),
    ("udp", 161): ("high", "SNMP は、推測しやすいコミュニティ名だと機器の情報が漏れます。", RESTRICT),
    ("udp", 389): ("high", "CLDAP は DDoS の踏み台になるおそれがあります。", RESTRICT),
    ("udp", 623): ("high", "IPMI にはパスワードハッシュが漏れる仕様上の問題があります。", RESTRICT),
    ("udp", 1900): ("medium", "SSDP は DDoS の踏み台になるおそれがあります。", RESTRICT),
    ("udp", 11211): ("high", "memcached は大規模な DDoS の踏み台になるおそれがあります。", RESTRICT),
}


def parse_nmap(text):
    """nmap の XML から、開いているポートの一覧を取り出す。"""
    start, end = text.find("<?xml"), text.rfind("</nmaprun>")
    if start < 0 or end < 0:
        raise RuntimeError("nmap の結果を読み取れませんでした: " + text[-300:].strip())
    root = ET.fromstring(text[start:end + len("</nmaprun>")])
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise RuntimeError("nmap が正常に終了しませんでした")
    found = []
    for p in root.iterfind("host/ports/port"):
        state = p.find("state").get("state")
        if state not in ("open", "open|filtered"):
            continue
        svc = p.find("service")
        attr = svc.attrib if svc is not None else {}
        found.append({
            "proto": p.get("protocol"), "port": int(p.get("portid")), "state": state,
            "service": attr.get("name", ""), "tunnel": attr.get("tunnel", ""),
            "product": attr.get("product", ""), "version": attr.get("version", ""),
            "extra": attr.get("extrainfo", ""),
            "cpes": [c.text for c in svc.iterfind("cpe")] if svc is not None else [],
        })
    return found


def cpe_package(cpe):
    """`cpe:/a:vendor:product:version` を分解する。バージョンがなければ None。"""
    parts = cpe.removeprefix("cpe:/").split(":")
    if len(parts) >= 4 and parts[0] == "a" and re.match(r"\d", parts[3]):
        return parts[1], parts[2], parts[3]
    return None


def nmap_percent(text, ranges):
    """nmap の途中経過を進捗(%)に直す。ranges は {処理名の一部: (開始%, 終了%)}。"""
    for task, percent in reversed(re.findall(r'<taskprogress task="([^"]+)"[^>]* percent="([\d.]+)"', text)):
        for name, (low, high) in ranges.items():
            if name in task:
                return low + (high - low) * float(percent) / 100
    return None


def _nmap(ctx, result, args, timeout, ranges):
    code, out = ctx.run(["nmap", "-Pn", "-n", "--stats-every", "5s", "-oX", "-", *args, ctx.ip], timeout,
                        lambda text: nmap_percent(text, ranges), tty=True)
    if code:
        raise RuntimeError(f"nmap が失敗しました(終了コード {code}): {out[-300:].strip()}")
    return parse_nmap(out)


def _evaluate(result, p):
    name = f"{p['port']}/{p['proto']}"
    desc = " ".join(x for x in (p["service"], p["product"], p["version"],
                                f"({p['extra']})" if p["extra"] else "") if x)
    default = ("info", "一覧にないポートです。意図して公開しているサービスか確認してください。", "")
    severity, risk, fix = RISKS.get((p["proto"], p["port"]), default)
    result.data.setdefault("ports", []).append({
        "port": name, "service": p["service"], "software": " ".join(filter(None, (p["product"], p["version"]))),
        "extra": p["extra"], "severity": severity, "risk": risk})
    if severity == "info":
        result.info(name, f"{desc} — {risk}")
    else:
        result.ng(name, Finding(f"open-{p['proto']}-{p['port']}", severity,
                                f"{name}({p['service'] or '不明'})が外部に公開されている",
                                f"{risk} {desc}", fix, p["product"], p["version"]))


def intercepted(numbers):
    """存在しないアドレスでも接続できるポートを返す。

    ルーターなど経路上の機器が代わりに応答していて、対象が開いているとは判断できない。
    """
    def answers(port):
        try:
            socket.create_connection((CONTROL_IP, port), timeout=5).close()
            return True
        except OSError:
            return False

    with ThreadPoolExecutor(16) as pool:
        return [p for p, hit in zip(numbers, pool.map(answers, numbers)) if hit]


def run_tcp(ctx, result):
    # SYN スキャン(-sS)は、応答のないポートが多いと極端に遅くなる環境があったため使わない。
    # --min-rate がないと、同じ理由で送信速度が下がり続ける
    found = _nmap(ctx, result, ["-sT", "-p-", "--min-rate", "500", "--max-rate", "800", "--max-retries", "2"], 1800, {"Scan": (0, 80)})
    ctx.progress(80)
    # 接続数の制限で漏れることがあるため、主要なポートは間隔を空けてもう一度確認する
    seen = {p["port"] for p in found if p["state"] == "open"}
    again = sorted({port for proto, port in RISKS if proto == "tcp"} - seen)
    found += _nmap(ctx, result, ["-sT", "-p", ",".join(map(str, again)), "--max-rate", "5",
                                 "--max-retries", "2"], 300, {"Scan": (80, 85)})
    fake = intercepted(sorted({p["port"] for p in found if p["state"] == "open"}))
    for port in fake:
        result.checks.append(Check(f"{port}/tcp", "warn", "ルーターなど経路上の機器が代わりに応答しているため、"
                                   "このサーバーで開いているか判定できません"))
    found = {p["port"]: p for p in found if p["state"] == "open" and p["port"] not in fake}
    found = [found[port] for port in sorted(found)]
    numbers = [p["port"] for p in found]
    ctx.open_ports = numbers
    result.info("TCP 全ポート(1〜65535)", f"開いているポート: {', '.join(map(str, numbers)) or 'なし'}")
    if not numbers:
        return
    services = _nmap(ctx, result, ["-sT", "-sV", "-p", ",".join(map(str, numbers))], 900, {"Service scan": (85, 98)})
    known = {p["port"]: p for p in services}
    for p in found:
        p = known.get(p["port"], p)
        _evaluate(result, p)
        for cpe in p["cpes"]:
            if pkg := cpe_package(cpe):
                ctx.packages.add((*pkg, f"{p['port']}/tcp"))
    if 587 in numbers:
        _starttls_auth(ctx, result)


def _starttls_auth(ctx, result):
    """暗号化前に SMTP 認証を受け付けていないか調べる(認証は試さない)。"""
    ctx.check_cancel()
    try:
        with smtplib.SMTP(ctx.ip, 587, local_hostname="localhost", timeout=15) as smtp:
            smtp.ehlo()
            auth, tls = smtp.has_extn("auth"), smtp.has_extn("starttls")
    except (OSError, smtplib.SMTPException) as e:
        result.error("587番の暗号化前の認証", f"接続できませんでした({type(e).__name__})")
        return
    if auth:
        result.ng("587番の暗号化前の認証", Finding(
            "smtp-plain-auth", "high", "SMTP 認証を暗号化前に受け付けている",
            "TLS の開始前に AUTH が提示されます。認証情報が平文で流れるおそれがあります。",
            "Postfix では `smtpd_tls_auth_only = yes` を設定する。"))
    else:
        result.ok("587番の暗号化前の認証", "AUTH は提示されません"
                  + ("(STARTTLS に対応)" if tls else "(STARTTLS の提示もありません)"))


def run_udp(ctx, result):
    found = _nmap(ctx, result, ["-sU", "-sV", "--version-intensity", "0", "-p", UDP_PORTS,
                                "--min-rate", "10", "--max-rate", "100", "--max-retries", "2"], 1200,
                  {"UDP Scan": (0, 60), "Service scan": (60, 98)})
    opened = [p for p in found if p["state"] == "open"]
    unknown = [str(p["port"]) for p in found if p["state"] != "open"]
    result.info("主要な UDP ポート", f"調べたポート: {UDP_PORTS}")
    for p in opened:
        _evaluate(result, p)
    if not opened:
        result.ok("応答した UDP ポート", "なし")
    if unknown:
        result.info("判定できなかった UDP ポート",
                    f"応答がなく、開いているか遮断されているか区別できません: {', '.join(unknown)}")
