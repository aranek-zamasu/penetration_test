"""サーバー上の selfscan-agent を、専用の SSH 鍵で呼び出す。"""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from agent import selfscan_agent as spec

from . import db, guides, ownership

AGENT_DIR = Path(spec.__file__).parent
USER = "selfscan"
HOSTKEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{60,80}={0,2}")


class RemoteError(Exception):
    pass


def key_path():
    """専用の鍵のパスを返す。なければ作る。鍵はデータ用ボリュームの外に出さない。"""
    path = db.path().parent / "agent" / "id_ed25519"
    if not path.exists():
        path.parent.mkdir(mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "selfscan", "-f", str(path)],
                       check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    return path


def public_key():
    return " ".join(key_path().with_suffix(".pub").read_text().split()[:2])


def install_script():
    script = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    source = Path(spec.__file__).read_text(encoding="utf-8").rstrip("\n")
    return script.replace("@PUBLIC_KEY@", public_key()).replace("@AGENT@", source)


def fingerprint(hostkey):
    digest = hashlib.sha256(base64.b64decode(hostkey.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def address(target):
    """接続先を、所有を確認できたドメインの IP アドレスに限る。"""
    ok, reason = ownership.verify(target["domain"], target["token"], target["nameserver"])
    if not ok:
        raise RemoteError(f"所有確認に失敗しました: {reason}")
    ips = ownership.public_ips(target["domain"])
    if len(ips) != 1:
        raise RemoteError(f"接続先を1つに決められません(IP アドレスが {len(ips)} 個あります)")
    return ips[0]


def scan_hostkey(target, port):
    try:
        p = subprocess.run(["ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(port), address(target)],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        p = None
    m = HOSTKEY.search(p.stdout) if p else None
    if not m:
        raise RemoteError(f"{port}番に SSH で接続できませんでした。ポート番号と、ファイアウォールの設定を確認してください")
    return m[0]


def call(target, request, timeout=60):
    """エージェントに要求を1つ送り、結果を返す。"""
    if not target["agent_hostkey"]:
        raise RemoteError("先にサーバーとの接続を設定してください")
    ip = address(target)
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp) / "known_hosts"
        known.write_text(f"selfscan-target {target['agent_hostkey']}\n")
        args = ["ssh", "-F", "/dev/null", "-T", "-i", str(key_path()), "-p", str(target["agent_port"]), "-l", USER]
        for option in ("BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes", f"UserKnownHostsFile={known}",
                       "GlobalKnownHostsFile=/dev/null", "HostKeyAlias=selfscan-target", "HostKeyAlgorithms=ssh-ed25519",
                       "ConnectTimeout=15", "ServerAliveInterval=15", "LogLevel=ERROR"):
            args += ["-o", option]
        try:
            p = subprocess.run([*args, ip], input=json.dumps(request), capture_output=True, text=True, timeout=timeout,
                               env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        except subprocess.TimeoutExpired:
            raise RemoteError("時間内に応答がありませんでした。サーバー側では処理が続いている場合があります。"
                              "少し待って、この画面の履歴を確認してください") from None
    try:
        response = json.loads(p.stdout)
        ok = response["ok"]
    except (ValueError, KeyError, TypeError):
        raise RemoteError(explain(p.stderr or p.stdout)) from None
    if not ok:
        raise RemoteError(response.get("error", "不明なエラー"))
    return response


def explain(text):
    if "Host key verification failed" in text or "HOST IDENTIFICATION" in text:
        return "サーバーのホスト鍵が、登録したものと違います。心当たりがなければ接続しないでください"
    if "Permission denied" in text:
        return "鍵が受け付けられませんでした。エージェントを設置したか、sshd の AllowUsers に selfscan があるか確認してください"
    if "timed out" in text or "refused" in text:
        return "SSH で接続できませんでした。ファイアウォールの接続数の制限にかかった場合は、1分ほど待ってやり直してください"
    return "エージェントから正しい応答がありませんでした: " + text.strip()[-300:]


def recipe_for(env, f, findings):
    """指摘に対応する設定を (名前, 値) で返す。自動で適用できないものは None。"""
    module, key = f["module"], f["key"]
    if module == "web" and env.web == "apache" and env.web_known:
        if key in spec.HEADERS:
            return "apache-headers", {"headers": [k for k in spec.HEADERS
                                                  if any(x["module"] == "web" and x["key"] == k for x in findings)]}
        if key == "server-signature" or (key == "version-disclosure" and "php/" not in f["detail"].lower()):
            return "apache-hide-version", {}
        if key == "no-https-redirect":
            return "apache-https-redirect", {"domain": env.domain}
    if key == "smtp-plain-auth":
        return "postfix-auth-tls-only", {}
    if module == "tls" and re.fullmatch(r"\d+-(SSLv[23]|TLS1|TLS1_1|BEAST|POODLE_SSL)", key):
        port = int(key.split("-")[0])
        if port in (25, 465, 587):
            return "postfix-tls", {}
        if port in (110, 143, 993, 995):
            return "dovecot-tls", {}
    if module == "cve":
        package = guides.PACKAGES.get(f["package"].lower())
        if package in spec.UPGRADABLE:
            return "upgrade", {"packages": [package]}
    return None


def fail2ban_for(ports):
    opened = {p["port"] for p in ports}
    jails = [j for j, names in (("sshd", {"22/tcp"}), ("postfix-sasl", {"25/tcp", "465/tcp", "587/tcp"}),
                                ("dovecot", {"110/tcp", "143/tcp", "993/tcp", "995/tcp"})) if names & opened]
    return ("fail2ban", {"jails": jails}) if jails else None
