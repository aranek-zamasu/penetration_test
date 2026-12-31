#!/usr/bin/python3 -I
"""selfscan-agent: 決められた設定だけをサーバーに適用するプログラム。

- 常駐せず、ポートも開かない。selfscan 専用の SSH 鍵で接続したときだけ sudo 経由で動く。
- 標準入力から JSON を1つ受け取り、結果を JSON で返す。任意のコマンドやファイルは受け付けない。
- できること: info(状態) / plan(差分の確認) / apply(適用) / rollback(取り消し)
- apply は、plan で確認した内容と完全に同じ場合だけ実行する。
- 適用前に必ずバックアップし、構文確認や反映に失敗したら自動で元に戻す。

Debian / Ubuntu のパッケージの標準的な構成を前提とする。Python の標準ライブラリだけで動く。
"""
import difflib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

VERSION = "1"
MAX_REQUEST = 64 * 1024
MARK = "# selfscan-agent が管理するファイルです。取り消しは selfscan の画面から行います。\n"

HEADERS = {
    "hsts": 'Header always set Strict-Transport-Security "max-age=31536000"',
    "header-x-content-type-options": 'Header always set X-Content-Type-Options "nosniff"',
    "header-clickjacking": 'Header always set X-Frame-Options "SAMEORIGIN"',
    "header-referrer-policy": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
    "header-permissions-policy": 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"',
}
JAILS = ("sshd", "postfix-sasl", "dovecot")
UPGRADABLE = ("apache2", "nginx", "openssh-server", "postfix", "dovecot-core", "mariadb-server", "mysql-server",
              "bind9", "vsftpd", "exim4", "redis-server", "proftpd-core", "openssl")
DOMAIN = re.compile(r"(?=.{4,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


class Refused(Exception):
    """実行できない理由を利用者に伝えるための例外。"""


class Plan:
    def __init__(self):
        self.files = {}      # パス: 新しい内容
        self.links = {}      # パス: リンク先
        self.install = []    # 導入するパッケージ
        self.upgrade = []    # 更新するパッケージ
        self.preview = ""    # ファイル以外の変更内容
        self.checks = []     # 構文確認のコマンド
        self.reloads = []    # 反映のコマンド
        self.active = ""     # 反映後に動いているべきサービス
        self.notes = []


class Agent:
    def __init__(self, root="/", run=None):
        self.root = Path(root)
        self.state = self.root / "var/lib/selfscan-agent"
        self.run = run or self._run

    # ---- 共通の処理 ----

    @staticmethod
    def _run(args, timeout=60):
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive",
               "NEEDRESTART_MODE": "l", "HOME": "/root"}
        try:
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=env, timeout=timeout, check=False)
        except FileNotFoundError:
            return 127, f"{args[0]} がありません"
        except subprocess.TimeoutExpired:
            return 124, f"{args[0]} が {timeout} 秒以内に終わりませんでした"
        return p.returncode, p.stdout.decode("utf-8", "replace")

    def path(self, name):
        return self.root / name.lstrip("/")

    def read(self, name):
        try:
            return self.path(name).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except UnicodeDecodeError:
            raise Refused(f"{name} の文字コードを読み取れないため、変更できません") from None

    def snapshot(self, name):
        """ファイルかリンクの今の状態を、元に戻せる形で返す。"""
        p = self.path(name)
        try:
            st = p.lstat()
        except FileNotFoundError:
            return {"type": "none"}
        if stat.S_ISLNK(st.st_mode):
            return {"type": "link", "target": os.readlink(p)}
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"{name} は通常のファイルではないため、変更できません")
        return {"type": "file", "text": self.read(name), "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}

    def restore(self, name, snap):
        p = self.path(name)
        if snap["type"] == "none":
            p.unlink(missing_ok=True)
        elif snap["type"] == "link":
            tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}")
            os.symlink(snap["target"], tmp)
            os.replace(tmp, p)
        else:
            self.write(name, snap["text"], snap)

    def write(self, name, text, like):
        """途中の状態が見えないように、一時ファイルに書いてから置き換える。"""
        p = self.path(name)
        tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, like.get("mode", 0o644))
            if "uid" in like:
                os.chown(tmp, like["uid"], like["gid"])
            os.replace(tmp, p)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # ---- 設定の種類ごとの計画 ----

    def need(self, name, label):
        if not self.path(name).exists():
            raise Refused(f"{label} が見つかりません({name})")

    def apache(self, plan, name, text):
        self.need("/etc/apache2/apache2.conf", "Apache")
        plan.files[f"/etc/apache2/conf-available/{name}.conf"] = MARK + text
        plan.links[f"/etc/apache2/conf-enabled/{name}.conf"] = f"../conf-available/{name}.conf"
        self.apache_reload(plan)

    @staticmethod
    def apache_reload(plan):
        plan.checks.append(["apache2ctl", "configtest"])
        plan.reloads.append(["systemctl", "reload", "apache2"])
        plan.active = "apache2"

    def plan_apache_hide_version(self, params):
        plan = Plan()
        # 名前順で最後に読み込まれ、既存の security.conf より優先される
        self.apache(plan, "zz-selfscan-version", "ServerTokens Prod\nServerSignature Off\n")
        return plan

    def plan_apache_headers(self, params):
        names = params["headers"]
        if not isinstance(names, list) or not names or any(n not in HEADERS for n in names):
            raise Refused("ヘッダーの指定が正しくありません")
        plan = Plan()
        # 前に適用したヘッダーを消さないように、まとめて書く
        current = self.read("/etc/apache2/conf-available/zz-selfscan-headers.conf") or ""
        lines = [line for key, line in HEADERS.items() if key in names or line in current]
        self.apache(plan, "zz-selfscan-headers", "\n".join(lines) + "\n")
        self.need("/etc/apache2/mods-available/headers.load", "Apache の headers モジュール")
        plan.links["/etc/apache2/mods-enabled/headers.load"] = "../mods-available/headers.load"
        if "hsts" in names:
            plan.notes.append("HSTS を有効にすると、ブラウザは1年間 HTTPS でしか接続しなくなります。取り消しても、すでに記憶したブラウザには残ります。")
        return plan

    def plan_apache_https_redirect(self, params):
        domain = params["domain"]
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise Refused("ドメイン名が正しくありません")
        self.need("/etc/apache2/apache2.conf", "Apache")
        blocks = []
        base = self.path("/etc/apache2").resolve()
        for p in sorted(self.path("/etc/apache2/sites-enabled").glob("*.conf")):
            real = p.resolve()
            if not real.is_relative_to(base):
                raise Refused(f"{p.name} が /etc/apache2 の外を指しているため、変更できません")
            name = "/" + str(real.relative_to(self.root.resolve()))
            text = self.read(name) or ""
            for m in re.finditer(r"(?ims)^[ \t]*<VirtualHost\s+([^>]*)>(.*?)^([ \t]*)</VirtualHost>", text):
                if re.search(r":80\b", m[1]):
                    blocks.append((name, text, m))
        named = [b for b in blocks if re.search(rf"(?im)^\s*Server(Name|Alias)\b.*(?<![\w.-]){re.escape(domain)}(?![\w.-])", b[2][2])]
        chosen = named or blocks
        if len(chosen) != 1:
            raise Refused(f"80番の VirtualHost が {len(chosen)} 個あり、対象を1つに決められません。手順を見て手動で設定してください")
        name, text, m = chosen[0]
        # 証明書の更新に使うパスは転送しない
        line = f"{m[3]}    RedirectMatch permanent ^/(?!\\.well-known/acme-challenge/)(.*)$ https://{domain}/$1\n"
        if line in m[2]:
            return Plan()
        if re.search(r"(?im)^\s*(Redirect|RedirectMatch|RewriteRule|ProxyPass)\b", m[2]):
            raise Refused(f"{name} の80番には、すでに転送などの設定があります。手順を見て手動で確認してください")
        plan = Plan()
        at = m.start(3)
        plan.files[name] = text[:at] + line + text[at:]
        self.apache_reload(plan)
        plan.notes.append(f"https://{domain}/ が正しく表示されることを、先に確認してください。")
        return plan

    def postfix(self, settings):
        self.need("/etc/postfix/main.cf", "Postfix")
        text = self.read("/etc/postfix/main.cf")
        # 1つの設定は、空白で始まる行に続くことがある
        entries, out = re.findall(r"(?m)^[^\n]*\n?(?:^(?:#[^\n]*\n)*[ \t]+[^\n]*\n?)*", text), []
        for entry in entries:
            key = entry.split("=", 1)[0].strip()
            if key in settings and not entry.startswith("#"):
                out += ["# selfscan-agent が無効化: " + x for x in entry.splitlines(keepends=True)]
            else:
                out.append(entry)
        body = "".join(out)
        plan = Plan()
        if body and not body.endswith("\n"):
            body += "\n"
        plan.files["/etc/postfix/main.cf"] = body + "".join(f"{k} = {v}\n" for k, v in settings.items())
        current = {k: self.effective(text, k) for k in settings}
        if current == settings:
            plan.files = {}
        plan.checks.append(["postfix", "check"])
        plan.reloads.append(["systemctl", "reload", "postfix"])
        plan.active = "postfix"
        master = self.read("/etc/postfix/master.cf") or ""
        over = sorted({k for k in settings if re.search(rf"(?m)^[^#\n]*-o\s*\{{?\s*{k}\s*=", master)})
        if over:
            plan.notes.append(f"master.cf で {', '.join(over)} が個別に指定されています。そちらが優先されるため、手動での修正も必要です。")
        return plan

    @staticmethod
    def effective(text, key):
        found = re.findall(rf"(?m)^{key}[ \t]*=[ \t]*(.*(?:\n[ \t]+.*)*)", text)
        return " ".join(found[-1].split()) if found else None

    def plan_postfix_tls(self, params):
        self.need("/etc/postfix/main.cf", "Postfix")
        code, out = self.run(["postconf", "-h", "mail_version"])
        m = re.match(r"(\d+)\.(\d+)", out)
        if code or not m or (int(m[1]), int(m[2])) < (3, 6):
            raise Refused("Postfix 3.6 以降であることを確認できませんでした。手順を見て手動で設定してください")
        plan = self.postfix({"smtpd_tls_protocols": ">=TLSv1.2", "smtpd_tls_mandatory_protocols": ">=TLSv1.2"})
        plan.notes.append("TLS 1.2 に対応していない古いメールソフトは、接続できなくなります。")
        return plan

    def plan_postfix_auth_tls_only(self, params):
        return self.postfix({"smtpd_tls_auth_only": "yes"})

    def plan_dovecot_tls(self, params):
        self.need("/etc/dovecot/conf.d", "Dovecot")
        plan = Plan()
        plan.files["/etc/dovecot/conf.d/99-selfscan.conf"] = MARK + "ssl_min_protocol = TLSv1.2\n"
        plan.checks.append(["doveconf", "-n"])
        plan.reloads.append(["systemctl", "reload", "dovecot"])
        plan.active = "dovecot"
        plan.notes.append("TLS 1.2 に対応していない古いメールソフトは、接続できなくなります。")
        return plan

    def plan_fail2ban(self, params):
        jails = params["jails"]
        if not isinstance(jails, list) or not jails or any(j not in JAILS for j in jails):
            raise Refused("監視対象の指定が正しくありません")
        plan = Plan()
        ignore = ["127.0.0.1/8", "::1"]
        try:
            # 今の接続元を遮断の対象から外し、自分を締め出さないようにする
            ignore.append(str(ipaddress.ip_address(os.environ.get("SSH_CONNECTION", "").split(" ")[0])))
            plan.notes.append(f"今の接続元 {ignore[-1]} は遮断しません。回線の IP が変わった場合は、適用し直してください。")
        except ValueError:
            pass
        text = ("[DEFAULT]\nbackend = systemd\nbanaction = nftables\nmaxretry = 3\nfindtime = 10m\nbantime = 1h\n"
                f"ignoreip = {' '.join(ignore)}\n") + "".join(f"\n[{j}]\nenabled = true\n" for j in JAILS if j in jails)
        plan.files["/etc/fail2ban/jail.d/zz-selfscan.local"] = MARK + text
        if not self.path("/usr/bin/fail2ban-server").exists():
            plan.install = ["fail2ban", "python3-systemd", "nftables"]
            plan.notes.append("取り消すと設定は元に戻りますが、導入したパッケージは残ります。")
        plan.checks.append(["fail2ban-client", "-t"])
        plan.reloads += [["systemctl", "enable", "fail2ban"], ["systemctl", "restart", "fail2ban"]]
        plan.active = "fail2ban"
        plan.notes.append("nftables の設定に flush ruleset がある場合、読み込み直した後は fail2ban の再起動が必要です。")
        return plan

    def plan_upgrade(self, params):
        names = params["packages"]
        if not isinstance(names, list) or not names or any(n not in UPGRADABLE for n in names):
            raise Refused("パッケージの指定が正しくありません")
        plan = Plan()
        code, out = self.run(["apt-get", "update", "-q"], 180)
        if code:
            raise Refused("パッケージ一覧を更新できませんでした: " + out[-500:])
        code, out = self.run(["apt-get", "-s", "-q", "install", "--only-upgrade", *sorted(set(names))], 120)
        if code:
            raise Refused("更新内容を確認できませんでした: " + out[-500:])
        plan.preview = "\n".join(x for x in out.splitlines() if x.startswith(("Inst ", "Remv ")))
        if "Remv " in plan.preview:
            raise Refused("パッケージの削除を伴うため実行しません。手動で確認してください:\n" + plan.preview)
        if plan.preview:
            plan.upgrade = sorted(set(names))
        plan.notes += ["パッケージの更新は取り消せません。関連するサービスは自動で再起動されます。",
                       "設定ファイルは今のものを残します。"]
        return plan

    RECIPES = {
        "apache-hide-version": ("Apache のバージョンを非表示にする", (), plan_apache_hide_version),
        "apache-headers": ("Apache にセキュリティヘッダーを追加する", ("headers",), plan_apache_headers),
        "apache-https-redirect": ("HTTP から HTTPS へ転送する", ("domain",), plan_apache_https_redirect),
        "postfix-tls": ("Postfix を TLS 1.2 以上に限定する", (), plan_postfix_tls),
        "postfix-auth-tls-only": ("Postfix の認証を暗号化後だけにする", (), plan_postfix_auth_tls_only),
        "dovecot-tls": ("Dovecot を TLS 1.2 以上に限定する", (), plan_dovecot_tls),
        "fail2ban": ("ログインの総当たりを fail2ban で遮断する", ("jails",), plan_fail2ban),
        "upgrade": ("パッケージを更新する", ("packages",), plan_upgrade),
    }

    # ---- 操作 ----

    def make_plan(self, recipe, params):
        if recipe not in self.RECIPES:
            raise Refused("対応していない設定です")
        _, names, build = self.RECIPES[recipe]
        if not isinstance(params, dict) or set(params) != set(names):
            raise Refused("設定の指定が正しくありません")
        plan = build(self, params)
        diff = []
        for name, text in list(plan.files.items()):
            old = self.read(name)
            if old == text:
                del plan.files[name]
                continue
            diff += difflib.unified_diff((old or "").splitlines(), text.splitlines(),
                                         name if old is not None else "/dev/null", name, n=2, lineterm="")
        for name, target in list(plan.links.items()):
            snap = self.snapshot(name)
            if snap == {"type": "link", "target": target}:
                del plan.links[name]
            elif snap["type"] != "none":
                raise Refused(f"{name} が想定と違う状態のため、変更しません")
            else:
                diff.append(f"リンクを作成: {name} -> {target}")
        diff += [f"パッケージを導入: {p}" for p in plan.install]
        if plan.preview:
            diff.append(plan.preview)
        text = "\n".join(diff)
        changed = bool(plan.files or plan.links or plan.install or plan.upgrade)
        # 変更しない部分も含めた今の内容を加え、確認後に書き換えられていたら検出する
        seen = {n: self.read(n) for n in plan.files}
        digest = hashlib.sha256(json.dumps([recipe, params, text, plan.files, plan.links, seen], sort_keys=True).encode()).hexdigest()
        return plan, {"title": self.RECIPES[recipe][0], "changed": changed, "diff": text, "notes": plan.notes, "hash": digest,
                      "commands": [" ".join(c) for c in plan.checks + plan.reloads]}

    def activate(self, plan_checks, reloads, active, log):
        """構文を確認して反映する。失敗したら False。"""
        for args in [*plan_checks, *reloads]:
            code, out = self.run(args, 120)
            log.append(f"$ {' '.join(args)}\n{out[-1500:].strip()}\n(終了コード {code})")
            if code:
                return False
        if active:
            code, out = self.run(["systemctl", "is-active", active])
            log.append(f"$ systemctl is-active {active}\n{out.strip()}")
            return code == 0
        return True

    def save(self, entry):
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        p = self.state / f"{entry['id']}.json"
        tmp = p.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entry, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)

    def history(self):
        entries = []
        for p in sorted(self.state.glob("*.json"), reverse=True)[:50]:
            try:
                entries.append(json.loads(p.read_text(encoding="utf-8")))
            except ValueError:
                continue
        return entries

    def info(self, request):
        try:
            text = self.path("/etc/os-release").read_text(encoding="utf-8")
            system = re.search(r'(?m)^PRETTY_NAME="?([^"\n]*)', text)[1]
        except (OSError, TypeError):
            system = "不明"
        keys = ("id", "recipe", "title", "status", "time", "reversible")
        return {"version": VERSION, "system": system, "history": [{k: e[k] for k in keys} for e in self.history()]}

    def plan(self, request):
        return self.make_plan(request.get("recipe"), request.get("params"))[1]

    def apply(self, request):
        recipe = request.get("recipe")
        plan, shown = self.make_plan(recipe, request.get("params"))
        if shown["hash"] != request.get("hash"):
            raise Refused("確認した後に、サーバーの設定か変更内容が変わりました。もう一度、変更内容を確認してください")
        if not shown["changed"]:
            raise Refused("すでに設定済みのため、変更はありません")
        if not plan.install:
            for args in plan.checks:
                code, out = self.run(args, 120)
                if code:
                    raise Refused("変更する前から設定の確認に失敗するため、中止しました: " + out[-500:].strip())
        before = {n: self.snapshot(n) for n in [*plan.files, *plan.links]}
        entry = {"id": time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3), "recipe": recipe, "title": shown["title"],
                 "time": int(time.time()), "status": "applying", "reversible": bool(before), "diff": shown["diff"],
                 "before": before, "after": {}, "checks": plan.checks, "reloads": plan.reloads, "active": plan.active}
        self.save(entry)
        log = []
        for args in ([["apt-get", "-y", "-q", "install", "--no-install-recommends", *plan.install]] if plan.install else []) + (
                [["apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
                  "install", "--only-upgrade", *plan.upgrade]] if plan.upgrade else []):
            code, out = self.run(args, 900)
            log.append(f"$ {' '.join(args)}\n{out[-3000:].strip()}\n(終了コード {code})")
            if code:
                entry["status"], entry["reversible"] = "failed", False
                self.save(entry)
                return {"id": entry["id"], "status": "failed", "log": "\n\n".join(log)}
        try:
            for name, text in plan.files.items():
                self.write(name, text, before[name])
            for name, target in plan.links.items():
                self.restore(name, {"type": "link", "target": target})
            ok = self.activate(plan.checks, plan.reloads, plan.active, log)
        except Exception as e:
            log.append(f"書き込みに失敗しました: {type(e).__name__}: {e}")
            ok = False
        if ok:
            entry["status"], entry["after"] = "applied", {n: self.snapshot(n) for n in before}
        else:
            log.append("失敗したため、元の設定に戻します")
            entry["status"], entry["reversible"] = self.revert(entry, log), False
        self.save(entry)
        return {"id": entry["id"], "status": entry["status"], "log": "\n\n".join(log)}

    def revert(self, entry, log):
        try:
            for name, snap in reversed(list(entry["before"].items())):
                self.restore(name, snap)
        except OSError as e:
            log.append(f"元に戻せませんでした: {type(e).__name__}: {e}")
            return "revert-failed"
        return "reverted" if self.activate(entry["checks"], entry["reloads"], entry["active"], log) else "revert-failed"

    def rollback(self, request):
        ident = request.get("id")
        entry = next((e for e in self.history() if e["id"] == ident), None)
        if not entry:
            raise Refused("適用の記録が見つかりません")
        if not entry["reversible"] or entry["status"] not in ("applied", "applying"):
            raise Refused("この変更は取り消せません")
        if entry["status"] == "applied":
            changed = [n for n, snap in entry["after"].items() if self.snapshot(n) != snap]
            if changed:
                raise Refused("適用した後に変更されているため、取り消しません。後から行った変更を先に取り消してください: " + ", ".join(changed))
        log = []
        result = self.revert(entry, log)
        entry["status"], entry["reversible"] = ("rolled-back" if result == "reverted" else result), result != "reverted"
        self.save(entry)
        return {"id": entry["id"], "status": entry["status"], "log": "\n\n".join(log)}

    def handle(self, request):
        actions = {"info": self.info, "plan": self.plan, "apply": self.apply, "rollback": self.rollback}
        try:
            if not isinstance(request, dict) or request.get("action") not in actions:
                raise Refused("対応していない操作です")
            return {"ok": True, **actions[request["action"]](request)}
        except Refused as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:
            return {"ok": False, "error": f"エージェントの内部エラー: {type(e).__name__}: {e}"}


def main():
    if len(sys.argv) > 1 or os.geteuid() != 0:
        print(json.dumps({"ok": False, "error": "引数なしで、root 権限で実行してください"}, ensure_ascii=False))
        return 1
    os.umask(0o022)
    data = sys.stdin.buffer.read(MAX_REQUEST + 1)
    try:
        request = json.loads(data) if len(data) <= MAX_REQUEST else None
    except ValueError:
        request = None
    # 同時に2つの変更を行わない
    with open("/run/selfscan-agent.lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            response = Agent().handle(request)
        except BlockingIOError:
            response = {"ok": False, "error": "別の操作を実行中です。終わってからやり直してください"}
    print(json.dumps(response, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
