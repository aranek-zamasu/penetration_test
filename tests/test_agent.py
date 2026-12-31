import json
import re
import subprocess

import pytest

from agent.selfscan_agent import HEADERS, UPGRADABLE, Agent
from app import db, guides, ownership, remote
from app.models import Finding
from tests.conftest import IP
from tests.test_app import fake, register, start, wait

VHOST = """<VirtualHost *:80>
    ServerName example.com
    DocumentRoot /var/www/html
</VirtualHost>
"""
MAIN_CF = """# comment
smtpd_banner = $myhostname
smtpd_tls_protocols = !SSLv2,
    !SSLv3
mynetworks = 127.0.0.0/8
"""


class Runner:
    """コマンドの代わり。fail に入れた文字列を含むコマンドを1回だけ失敗させる。"""

    def __init__(self):
        self.calls, self.fail, self.output = [], [], {"postconf": "3.7.11\n"}

    def __call__(self, args, timeout=60):
        line = " ".join(args)
        self.calls.append(line)
        failed = next((f for f in self.fail if f in line), None)
        if failed:
            self.fail.remove(failed)
            return 1, "boom"
        return 0, next((v for k, v in self.output.items() if k in line), "")


@pytest.fixture
def server(tmp_path):
    tmp_path = tmp_path / "server"
    files = {
        "etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n',
        "etc/apache2/apache2.conf": "", "etc/apache2/mods-available/headers.load": "",
        "etc/apache2/sites-available/000-default.conf": VHOST,
        "etc/postfix/main.cf": MAIN_CF, "etc/postfix/master.cf": "smtp inet n - y - - smtpd\n",
        "etc/dovecot/conf.d/10-ssl.conf": "", "etc/fail2ban/jail.d/x.conf": "", "usr/bin/fail2ban-server": ""}
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for d in ("conf-available", "conf-enabled", "mods-enabled", "sites-enabled"):
        (tmp_path / "etc/apache2" / d).mkdir(exist_ok=True)
    (tmp_path / "etc/apache2/sites-enabled/000-default.conf").symlink_to("../sites-available/000-default.conf")
    agent = Agent(tmp_path, Runner())
    agent.tmp = tmp_path
    return agent


def tree(agent):
    base = agent.tmp / "etc"
    return {str(p.relative_to(base)): (str(p.readlink()) if p.is_symlink() else p.read_text(), p.lstat().st_mode)
            for p in base.rglob("*") if p.is_symlink() or p.is_file()}


def plan(agent, recipe, params=None):
    return agent.handle({"action": "plan", "recipe": recipe, "params": params or {}})


def apply(agent, recipe, params=None):
    p = plan(agent, recipe, params)
    assert p["ok"], p
    return agent.handle({"action": "apply", "recipe": recipe, "params": params or {}, "hash": p["hash"]})


CASES = [("apache-hide-version", {}), ("apache-headers", {"headers": ["header-referrer-policy", "hsts"]}),
         ("apache-https-redirect", {"domain": "example.com"}), ("postfix-tls", {}), ("postfix-auth-tls-only", {}),
         ("dovecot-tls", {}), ("fail2ban", {"jails": ["sshd", "dovecot"]})]


@pytest.mark.parametrize("recipe,params", CASES)
def test_plan_apply_and_rollback(server, recipe, params):
    before = tree(server)
    p = plan(server, recipe, params)
    assert p["changed"] and p["diff"] and tree(server) == before
    done = apply(server, recipe, params)
    assert done["status"] == "applied" and tree(server) != before
    assert not plan(server, recipe, params)["changed"]
    assert server.handle({"action": "rollback", "id": done["id"]})["status"] == "rolled-back"
    assert tree(server) == before


@pytest.mark.parametrize("recipe,params", CASES)
@pytest.mark.parametrize("step", ["systemctl re", "is-active"])
def test_failure_restores_everything(server, recipe, params, step):
    before = tree(server)
    p = plan(server, recipe, params)
    server.run.fail = [step]
    r = server.handle({"action": "apply", "recipe": recipe, "params": params, "hash": p["hash"]})
    assert r["status"] == "reverted" and tree(server) == before


def test_existing_error_is_not_touched(server):
    before, p = tree(server), plan(server, "apache-hide-version")
    server.run.fail = ["configtest"]
    r = server.handle({"action": "apply", "recipe": "apache-hide-version", "params": {}, "hash": p["hash"]})
    assert not r["ok"] and "変更する前から" in r["error"] and tree(server) == before


def test_apply_requires_the_reviewed_plan(server):
    p = plan(server, "postfix-auth-tls-only")
    (server.tmp / "etc/postfix/main.cf").write_text(MAIN_CF + "relayhost = x\n")
    r = server.handle({"action": "apply", "recipe": "postfix-auth-tls-only", "params": {}, "hash": p["hash"]})
    assert not r["ok"] and "もう一度" in r["error"]


def test_rollback_refuses_to_overwrite_later_changes(server):
    done = apply(server, "postfix-auth-tls-only")
    with (server.tmp / "etc/postfix/main.cf").open("a") as f:
        f.write("relayhost = x\n")
    assert not server.handle({"action": "rollback", "id": done["id"]})["ok"]
    assert "relayhost = x" in (server.tmp / "etc/postfix/main.cf").read_text()


def test_postfix_continuation_lines_are_disabled_together(server):
    apply(server, "postfix-tls")
    text = (server.tmp / "etc/postfix/main.cf").read_text()
    active = [x for x in text.splitlines() if x and not x.startswith("#")]
    assert active == ["smtpd_banner = $myhostname", "mynetworks = 127.0.0.0/8", "smtpd_tls_protocols = >=TLSv1.2",
                      "smtpd_tls_mandatory_protocols = >=TLSv1.2"]


def test_postfix_override_and_old_version(server):
    (server.tmp / "etc/postfix/master.cf").write_text("smtps inet n - y - - smtpd\n  -o smtpd_tls_protocols=TLSv1\n")
    assert any("master.cf" in n for n in plan(server, "postfix-tls")["notes"])
    server.run.output["postconf"] = "3.5.1"
    assert not plan(server, "postfix-tls")["ok"]


def test_headers_are_accumulated(server):
    apply(server, "apache-headers", {"headers": ["hsts"]})
    apply(server, "apache-headers", {"headers": ["header-referrer-policy"]})
    text = (server.tmp / "etc/apache2/conf-available/zz-selfscan-headers.conf").read_text()
    assert HEADERS["hsts"] in text and HEADERS["header-referrer-policy"] in text


@pytest.mark.parametrize("text", [VHOST + VHOST, VHOST.replace("    Doc", "    Redirect / https://x/\n    Doc"), ""])
def test_redirect_refuses_ambiguous_config(server, text):
    (server.tmp / "etc/apache2/sites-available/000-default.conf").write_text(text)
    assert not plan(server, "apache-https-redirect", {"domain": "example.com"})["ok"]


@pytest.mark.parametrize("bad", [
    None, [], {}, {"action": "shell"}, {"action": ["plan"]}, {"action": "plan"},
    {"action": "plan", "recipe": "x", "params": {}}, {"action": "plan", "recipe": ["x"], "params": {}},
    {"action": "plan", "recipe": "apache-hide-version", "params": {"extra": 1}},
    {"action": "plan", "recipe": "apache-headers", "params": {"headers": ["x\nInclude /etc/passwd"]}},
    {"action": "plan", "recipe": "apache-headers", "params": {"headers": [["a"]]}},
    {"action": "plan", "recipe": "apache-https-redirect", "params": {"domain": "a.com\nInclude /etc/shadow"}},
    {"action": "plan", "recipe": "apache-https-redirect", "params": {"domain": "a.com\n"}},
    {"action": "plan", "recipe": "upgrade", "params": {"packages": ["-o=x"]}},
    {"action": "plan", "recipe": "upgrade", "params": {"packages": ["bash"]}},
    {"action": "plan", "recipe": "fail2ban", "params": {"jails": ["sshd]\naction=x"]}},
    {"action": "rollback", "id": "../../etc/passwd"}])
def test_rejects_anything_outside_the_allowed_operations(server, bad):
    before = tree(server)
    assert not server.handle(bad)["ok"]
    assert tree(server) == before and server.run.calls == []


def test_upgrade(server):
    server.run.output["apt-get -s"] = "Inst apache2 [2.4.62-1] (2.4.66-1 Debian)\n"
    assert "2.4.66-1" in plan(server, "upgrade", {"packages": ["apache2"]})["diff"]
    done = apply(server, "upgrade", {"packages": ["apache2"]})
    assert done["status"] == "applied" and any("--only-upgrade apache2" in c and "-y" in c for c in server.run.calls)
    assert not server.handle({"action": "rollback", "id": done["id"]})["ok"]
    server.run.output["apt-get -s"] = "Remv something [1]\n"
    assert not plan(server, "upgrade", {"packages": ["apache2"]})["ok"]


def test_current_connection_is_not_banned(server, monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "198.51.100.7 50000 192.0.2.10 22")
    assert "ignoreip = 127.0.0.1/8 ::1 198.51.100.7" in plan(server, "fail2ban", {"jails": ["sshd"]})["diff"]
    monkeypatch.setenv("SSH_CONNECTION", "x\naction=y 1 2 3")
    assert "action=y" not in plan(server, "fail2ban", {"jails": ["sshd"]})["diff"]


def test_backup_is_private(server):
    done = apply(server, "postfix-auth-tls-only")
    state = server.tmp / "var/lib/selfscan-agent"
    assert state.stat().st_mode & 0o777 == 0o700
    assert (state / f"{done['id']}.json").stat().st_mode & 0o777 == 0o600
    assert "before" not in json.dumps(server.handle({"action": "info"})["history"])


# ---- 画面側 ----

def test_every_recipe_from_findings_is_accepted(server):
    env = guides.Env("example.com", IP, [], "Apache httpd")

    def f(module, key, **extra):
        return {"module": module, "key": key, "detail": "", "package": "", **extra}

    found = [f("web", "hsts"), f("web", "version-disclosure"), f("web", "no-https-redirect"), f("tcp", "smtp-plain-auth"),
             f("tls", "465-TLS1"), f("tls", "993-TLS1_1"), f("cve", "cve-http_server", package="http_server")]
    server.run.output["apt-get -s"] = "Inst apache2 [1] (2)\n"
    for x in found:
        recipe = remote.recipe_for(env, x, found)
        assert recipe and plan(server, *recipe)["ok"], x
    assert plan(server, *remote.fail2ban_for([{"port": "22/tcp"}]))["ok"]
    for x in (f("dns", "dmarc-missing"), f("tls", "443-TLS1"), f("web", "cert-domain"), f("tcp", "open-tcp-3306"),
              f("web", "version-disclosure", detail="PHP/8.1")):
        assert remote.recipe_for(env, x, found) is None
    assert remote.recipe_for(guides.Env("example.com", IP, [], "nginx"), found[0], found) is None
    assert set(guides.PACKAGES.values()) <= set(UPGRADABLE)


def test_install_script_is_complete(database, tmp_path):
    script = remote.install_script()
    assert "@AGENT@" not in script and "@PUBLIC_KEY@" not in script and "PRIVATE" not in script
    assert remote.public_key() in script
    path = tmp_path / "install.sh"
    path.write_text(script)
    subprocess.run(["sh", "-n", str(path)], check=True)
    assert (remote.key_path().stat().st_mode & 0o777) == 0o600
    body = re.search(r"<<'SELFSCAN_AGENT_EOF'\n(.*?)\nSELFSCAN_AGENT_EOF\n", script, re.S)[1]
    compile(body, "agent", "exec")


HOSTKEY = "ssh-ed25519 " + "A" * 68


def test_plan_and_apply_from_page(client, server, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: r.ng("x", Finding("smtp-plain-auth", "high", "平文認証")), "tcp")
    scan = start(client, path, modules=["tcp"]).headers["location"]
    wait(scan)
    assert "接続を設定する" in client.get(scan).text
    assert client.post(path + "/agent/hostkey", data={"port": "22", "hostkey": "bad\nkey"}).status_code == 400
    monkeypatch.setattr(remote, "scan_hostkey", lambda t, p: HOSTKEY)
    assert remote.fingerprint(HOSTKEY) in client.post(path + "/agent/hostkey", data={"port": "22"}).text
    assert not db.row("SELECT agent_hostkey FROM targets")["agent_hostkey"]

    def call(target, request, timeout=60):
        r = server.handle(request)
        if not r["ok"]:
            raise remote.RemoteError(r["error"])
        return r

    monkeypatch.setattr(remote, "call", call)
    assert "接続できました" in client.post(path + "/agent/hostkey", data={"port": "22", "hostkey": HOSTKEY}).text
    assert "変更内容を確認" in client.get(scan).text
    form = {"recipe": "postfix-auth-tls-only", "params": "{}"}
    html = client.post(path + "/agent/plan", data=form).text
    digest = re.search(r'name="digest" value="(\w+)"', html)[1]
    assert "smtpd_tls_auth_only = yes" in html
    assert client.post(path + "/agent/apply", data={**form, "digest": "x"}).status_code == 502
    assert "結果: 適用済み" in client.post(path + "/agent/apply", data={**form, "digest": digest}).text
    entry = re.search(r'name="entry" value="([\w-]+)"', client.post(path + "/agent/info").text)[1]
    assert "元の設定に戻しました" in client.post(path + "/agent/rollback", data={"entry": entry}).text
    assert client.post(path + "/agent/plan", data={"recipe": "x", "params": "{"}).status_code == 400


def test_params_survive_the_form(client, monkeypatch):
    path = register(client)
    db.execute("UPDATE targets SET agent_hostkey=?", HOSTKEY)
    fake(monkeypatch, lambda c, r: (r.ng("x", Finding("hsts", "low", "HSTS")), setattr(r, "raw", "Server: Apache")), "web")
    scan = start(client, path, modules=["web"]).headers["location"]
    wait(scan)
    import html
    value = re.search(r'name="params" value="([^"]*)"', client.get(scan).text)[1]
    assert json.loads(html.unescape(value)) == {"headers": ["hsts"]}


def test_no_connection_without_ownership(database, monkeypatch):
    target = {"domain": "example.com", "token": "x", "nameserver": "", "agent_hostkey": HOSTKEY, "agent_port": "22"}
    monkeypatch.setattr(ownership, "verify", lambda *a: (False, "TXT なし"))
    with pytest.raises(remote.RemoteError, match="所有確認"):
        remote.call(target, {"action": "info"})
