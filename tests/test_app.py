import threading
import time

import pytest

from app import db, ownership, runner
from app.models import Finding
from app.scanners import dns_mail
from tests.conftest import IP


def register(client):
    path = client.post("/targets", data={"domain": "Example.com"}).headers["location"]
    client.post(path + "/verify")
    return path


def start(client, path, **data):
    return client.post(path + "/scans", data={"ip": IP, "confirm": "yes", "modules": ["dns"], **data})


def wait(scan_path):
    scan_id = int(scan_path.rsplit("/", 1)[1])
    for _ in range(100):
        if not runner.is_running():
            return db.row("SELECT * FROM scans WHERE id=?", scan_id)
        time.sleep(0.05)
    pytest.fail("診断が終わらない")


def fake(monkeypatch, func, module="dns"):
    monkeypatch.setitem(runner.MODULES, module, (*runner.MODULES[module][:2], func))


def test_rejects_other_origin_and_host(client):
    assert client.post("/targets", data={"domain": "a.com"}, headers={"Origin": "http://evil.test"}).status_code == 403
    assert client.post("/targets", data={"domain": "a.com"}, headers={"Origin": "null"}).status_code == 403
    assert client.get("/", headers={"Host": "evil.test"}).status_code == 400


def test_invalid_domain_is_shown_escaped(client):
    r = client.post("/targets", data={"domain": "<script>alert(1)</script>"})
    assert r.status_code == 400 and "<script>alert" not in r.text


def test_scan_requires_confirmation_ownership_and_current_ip(client, monkeypatch):
    path = register(client)
    assert start(client, path, confirm="").status_code == 400
    assert start(client, path, modules=[]).status_code == 400
    assert start(client, path, ip="198.51.100.1").status_code == 400
    monkeypatch.setattr(ownership, "verify", lambda *a: (False, "TXT なし"))
    assert start(client, path).status_code == 400
    assert db.rows("SELECT * FROM scans") == []


def test_history_and_diff(client, monkeypatch):
    path = register(client)

    def first(ctx, result):
        result.ng("A", Finding("a", "high", "指摘A", "<b>x</b>"))
        result.ng("B", Finding("b", "low", "指摘B"))

    def second(ctx, result):
        result.ng("A", Finding("a", "high", "指摘A"))
        result.ng("C", Finding("c", "low", "指摘C", package="apache", version="2.4", cves=[{"id": "CVE-2024-0001", "score": 9.8}]))

    fake(monkeypatch, first)
    one = start(client, path).headers["location"]
    assert wait(one)["status"] == "done"
    assert "<b>x</b>" not in client.get(one).text
    fake(monkeypatch, second)
    two = start(client, path).headers["location"]
    assert wait(two)["status"] == "done"
    html = client.get(two).text
    for text in ("継続", "新規", "解消", "指摘B", "apache 2.4", "CVE-2024-0001"):
        assert text in html
    assert client.get(path).text.count('<td><a href="/scans/') == 2


def test_partial_result_is_kept_and_not_called_resolved(client, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: r.ng("A", Finding("a", "high", "指摘A")))
    wait(start(client, path).headers["location"])

    def broken(ctx, result):
        result.ok("途中まで")
        raise RuntimeError("遮断された")

    fake(monkeypatch, broken)
    two = start(client, path).headers["location"]
    assert wait(two)["status"] == "partial"
    html = client.get(two).text
    assert "遮断された" in html and "途中まで" in html and "指摘A" not in html


def test_one_scan_at_a_time_and_cancel(client, monkeypatch):
    path = register(client)
    entered = threading.Event()

    def slow(ctx, result):
        entered.set()
        ctx.run(["sleep", "60"], 60)

    fake(monkeypatch, slow)
    scan = start(client, path).headers["location"]
    assert entered.wait(3)
    assert start(client, path).status_code == 409
    began = time.monotonic()
    client.post(scan + "/cancel")
    assert wait(scan)["status"] == "cancelled"
    assert time.monotonic() - began < 4


def test_stops_when_ownership_is_lost(client, monkeypatch):
    path = register(client)
    ran = []

    def first(ctx, result):
        monkeypatch.setattr(ownership, "verify", lambda *a: (False, "TXT なし"))

    fake(monkeypatch, first)
    fake(monkeypatch, lambda c, r: ran.append(1), "tcp")
    scan = start(client, path, modules=["dns", "tcp"]).headers["location"]
    assert wait(scan)["status"] == "failed" and not ran


def test_command_timeout_kills_process():
    with pytest.raises(runner.CommandTimeout):
        runner.Context("example.com", IP).run(["sleep", "30"], 1)


def test_interrupted_scan_is_marked_failed(database):
    t = db.execute("INSERT INTO targets(domain,token,created_at) VALUES('a.com','x','2026-01-01T00:00:00+00:00')")
    db.execute("INSERT INTO scans(target_id,ip,status,started_at) VALUES(?,?,'running',?)", t, IP, db.now())
    db.init()
    assert db.row("SELECT status FROM scans")["status"] == "failed"


def test_nameserver_choice_is_shown_saved_and_used(client, monkeypatch):
    path = register(client)
    html = client.post(path + "/verify").text
    assert "ns1.example.net" in html and "一致なし" in html and "old&lt;i&gt;" in html
    assert client.post(path + "/verify", data={"nameserver": "ns2.example.net"}).status_code == 400
    assert client.post(path + "/verify", data={"nameserver": "ns1.example.net"}).status_code == 200
    used = []
    monkeypatch.setattr(ownership, "verify", lambda d, t, ns: used.append(ns) or (True, ""))
    fake(monkeypatch, lambda c, r: None)
    wait(start(client, path).headers["location"])
    assert used == ["ns1.example.net"] * 2


def test_unregistered_nameserver_is_rejected(client):
    path = register(client)
    r = client.post(path + "/verify", data={"nameserver": "ns.evil.test"})
    assert r.status_code == 400 and "管理ネームサーバーではありません" in r.text
    assert db.row("SELECT nameserver, verified_at FROM targets") == {"nameserver": "", "verified_at": None}


def test_old_database_is_migrated(database):
    with db.connect() as con:
        con.execute("ALTER TABLE targets DROP COLUMN nameserver")
        con.execute("ALTER TABLE steps DROP COLUMN data")
        con.execute("ALTER TABLE targets DROP COLUMN selectors")
        con.execute("INSERT INTO targets(domain,token,created_at) VALUES('a.com','x','2026')")
    db.init()
    assert db.row("SELECT domain, nameserver FROM targets") == {"domain": "a.com", "nameserver": ""}


def test_progress_is_shown_while_running(client, monkeypatch):
    path = register(client)

    def slow(ctx, result):
        ctx.run(["sh", "-c", "echo 42; echo 'WARNING: <slow>'; sleep 60"], 60,
                lambda text: 42 if "42" in text else None)

    fake(monkeypatch, slow)
    scan = start(client, path).headers["location"]
    for _ in range(100):
        data = client.get(scan + "/state").json()
        if data["progress"]["percent"]:
            break
        time.sleep(0.05)
    progress = data["progress"]
    assert (progress["total"], progress["module"], progress["percent"]) == (42, "dns", 42)
    assert progress["errors"] == ["WARNING: <slow>"] and "42" in progress["log"]
    assert "WARNING: <slow>" in client.get(scan + "/raw/dns").text
    assert '<span id="step-text">42%</span>' in client.get(scan).text
    assert "実行中 42%" in client.get(path).text
    client.post(scan + "/cancel")
    wait(scan)
    assert client.get(scan + "/state").json()["progress"] is None
    # 中止しても、それまでの出力と警告が残る
    assert "42" in client.get(scan + "/raw/dns").text
    assert "WARNING: &lt;slow&gt;" in client.get(scan).text
    assert 'id="live"' not in client.get(scan).text


def test_output_is_kept_when_command_times_out(client, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: c.run(["sh", "-c", "echo 'sendto in send_ip: Operation not permitted'; sleep 30"], 1))
    scan = start(client, path).headers["location"]
    assert wait(scan)["status"] == "partial"
    html = client.get(scan).text
    assert "以内に終わりませんでした" in html and "Operation not permitted" in html


def test_delete_one_and_clear_all(client, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: r.ng("A", Finding("a", "high", "指摘A", "", "`x<y` にする")))
    scans = []
    for _ in range(3):
        scans.append(start(client, path).headers["location"])
        wait(scans[-1])
    assert "<code>x&lt;y</code>" in client.get(scans[0]).text
    assert "指摘件数の推移" in client.get(path).text
    assert client.post(scans[0] + "/delete").headers["location"] == path
    assert client.get(scans[0]).status_code == 404 and client.get(scans[1]).status_code == 200
    assert "2 件の診断結果を削除しました" in client.post(path + "/clear").text
    for table in ("scans", "steps", "findings"):
        assert db.rows(f"SELECT * FROM {table}") == []
    assert db.row("SELECT verified_at FROM targets")["verified_at"]


def test_running_scan_is_not_deleted(client, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: c.sleep(30))
    scan = start(client, path).headers["location"]
    assert client.post(scan + "/delete").status_code == 409
    client.post(path + "/clear")
    assert client.get(scan).status_code == 200
    client.post(scan + "/cancel")
    assert wait(scan)["status"] == "cancelled"


def test_ports_and_software_tables(client, monkeypatch):
    path = register(client)

    def scan_ports(ctx, result):
        result.data["ports"] = [{"port": "22/tcp", "service": "ssh", "software": "OpenSSH 9.2p1", "extra": "",
                                 "severity": "info", "risk": "総当たり"}]
        ctx.packages.add(("openbsd", "openssh", "9.2p1", "22/tcp"))

    fake(monkeypatch, scan_ports)
    scan = start(client, path).headers["location"]
    wait(scan)
    html = client.get(scan).text
    assert "OpenSSH 9.2p1" in html and "<code>9.2p1</code>" in html


def test_selector_is_checked_saved_and_used(client, monkeypatch):
    path = register(client)
    monkeypatch.setattr(dns_mail, "fresh_txt", lambda d, n: {
        "sel1._domainkey.example.com": ["v=DKIM1; p=AAA"], "_dmarc.example.com": ["v=DMARC1; p=reject"]}.get(n, []))
    html = client.post(path + "/mail", data={"selectors": "sel1, none"}).text
    assert "公開鍵あり" in html and "公開鍵なし" in html and "適用される方針: reject" in html
    assert 'value="sel1 none"' in client.get(path).text
    bad = client.post(path + "/mail", data={"selectors": "<xss>"})
    assert bad.status_code == 400 and "<xss>" not in bad.text and "&lt;xss&gt;" in bad.text
    used = []
    fake(monkeypatch, lambda c, r: used.append(c.selectors))
    wait(start(client, path).headers["location"])
    assert used == [["sel1", "none"]]
