import http.server
import shutil
import threading
import urllib.error

import dns.resolver
import pytest

from app import ownership
from app.models import Result, diff_findings
from app.runner import Context
from app.scanners import cve, dns_mail, nikto, ports, tls, web

IP = "192.0.2.10"


def keys(result):
    return {f.key for f in result.findings}


@pytest.mark.parametrize("text,expected", [
    (" Example.COM. ", "example.com"), ("sub.example.co.jp", "sub.example.co.jp"), ("日本語.jp", "xn--wgv71a119e.jp")])
def test_normalize_domain(text, expected):
    assert ownership.normalize_domain(text) == expected


@pytest.mark.parametrize("text", ["", "localhost", "192.0.2.1", "https://example.com", "-oX.example.com",
                                  "a.com; id", "a..com", "example.com/path", "::1", "a.com\nb.com"])
def test_normalize_domain_rejects(text):
    with pytest.raises(ValueError):
        ownership.normalize_domain(text)


def test_verify_needs_exact_token(monkeypatch):
    records = {"ns1": ["v=spf1 -all"], "ns2": ["selfscan-verify=abc"]}
    monkeypatch.setattr(ownership, "nameservers", lambda d: list(records))
    monkeypatch.setattr(ownership, "ask", lambda ns, d: {"ns": ns, "ip": IP, "records": records[ns], "error": ""})
    assert ownership.verify("example.com", "abc")[0]
    assert ownership.verify("example.com", "abc", "ns2")[0]
    assert not ownership.verify("example.com", "abc", "ns1")[0]
    assert not ownership.verify("example.com", "abc", "other")[0]
    assert not ownership.verify("example.com", "ab")[0]
    monkeypatch.setattr(ownership, "nameservers", lambda d: [])
    assert not ownership.verify("example.com", "abc")[0]


def test_private_addresses_are_excluded(monkeypatch):
    monkeypatch.setattr(ownership, "query", lambda n, t: ["10.0.0.1", "127.0.0.1", "169.254.169.254", "8.8.8.8"])
    assert ownership.public_ips("example.com") == ["8.8.8.8"]


def dns_run(monkeypatch, records, domain="example.com", selectors=()):
    monkeypatch.setattr(dns_mail, "query", lambda n, t: records.get((n, t), []))
    monkeypatch.setattr(dns_mail, "fresh_txt", lambda d, n: records.get((n, "TXT"), []))
    result = Result()
    dns_mail.run(Context(domain, IP, selectors=list(selectors)), result)
    return result


def test_dns_missing_records(monkeypatch):
    assert keys(dns_run(monkeypatch, {})) == {"spf-missing", "dmarc-missing", "dkim-not-found", "caa-missing"}


def test_dns_good_records(monkeypatch):
    r = dns_run(monkeypatch, {
        ("example.com", "TXT"): ["v=spf1 mx -all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("mail._domainkey.example.com", "TXT"): ["v=DKIM1; p=AAA"], ("example.com", "CAA"): ['0 issue "x"']})
    assert not r.findings and not r.incomplete


def test_revoked_dkim_key_is_not_counted(monkeypatch):
    r = dns_run(monkeypatch, {("mail._domainkey.example.com", "TXT"): ["v=DKIM1; p="]})
    assert "dkim-not-found" in keys(r)


def test_dmarc_parent_policy_applies_to_subdomain(monkeypatch):
    r = dns_run(monkeypatch, {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; sp=none"]}, "a.example.com")
    assert "dmarc-none" in keys(r)


def test_dns_failure_is_not_reported_as_missing(monkeypatch):
    def fail(n, t):
        raise dns.resolver.NoNameservers
    monkeypatch.setattr(dns_mail, "query", fail)
    monkeypatch.setattr(dns_mail, "fresh_txt", lambda d, n: fail(n, "TXT"))
    result = Result()
    dns_mail.run(Context("example.com", IP), result)
    assert not result.findings and result.incomplete


NMAP = """<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1">
<cpe>cpe:/a:openbsd:openssh:9.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""


def test_tcp_scan(monkeypatch):
    ctx = Context("example.com", IP)
    monkeypatch.setattr(ctx, "run", lambda args, timeout, watch=None, tty=False: (0, NMAP))
    monkeypatch.setattr(ports, "intercepted", lambda numbers: [])
    result = Result()
    ports.run_tcp(ctx, result)
    assert ctx.open_ports == [22, 3306]
    assert ctx.packages == {("openbsd", "openssh", "9.2p1", "22/tcp")}
    assert keys(result) == {"open-tcp-3306"}


def test_nmap_truncated_output_is_error():
    with pytest.raises(RuntimeError):
        ports.parse_nmap("permission denied")


def test_tls_parse():
    r = Result()
    assert tls.parse([{"id": "TLS1", "severity": "LOW", "finding": "offered"}, {"id": "TLS1_2", "severity": "OK"},
                      {"id": "heartbleed", "severity": "CRITICAL", "finding": "VULNERABLE", "cve": "CVE-2014-0160"}], 465, r)
    assert keys(r) == {"465-TLS1", "465-heartbleed"}
    assert r.findings[1].cves == [{"id": "CVE-2014-0160"}]


@pytest.mark.parametrize("items", [[], [{"id": "scanProblem", "severity": "FATAL", "finding": "x"}]])
def test_tls_incomplete(items):
    r = Result()
    assert not tls.parse(items, 443, r) and r.incomplete


def test_nikto_parse_dedupes_and_skips_headers():
    r = Result()
    v = {"id": "1", "url": "/admin", "method": "GET", "msg": "found", "references": "CVE-2020-1234"}
    nikto.parse([{"vulnerabilities": [v, v, {"id": "2", "url": "/", "msg": "Suggested header missing: Referrer-Policy"}]}], r)
    assert keys(r) == {"1-/admin"} and r.findings[0].cves == [{"id": "CVE-2020-1234"}]


@pytest.mark.parametrize("text,good", [
    ("+ 7958 requests: 0 errors and 3 items reported", True), ("+ 300 requests: 13 errors and 2 items", False),
    ("+ ERROR: Host maximum execution time of 2400 seconds reached\n+ 10 requests: 0 errors", False), ("", False)])
def test_nikto_completion(text, good):
    r = Result()
    nikto.check_completion(text, r)
    assert bool(r.incomplete) != good


def test_nikto_outdated_package():
    r = Result()
    nikto.parse([{"vulnerabilities": [{"id": "1", "url": "/", "msg": "Apache/2.4.1 appears to be outdated (current is 2.4.66)."}]}], r)
    assert (r.findings[0].package, r.findings[0].version) == ("Apache", "2.4.1")


def test_cpe_and_score():
    assert cve.to_cpe("openbsd", "openssh", "9.2p1") == "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"
    assert cve.to_cpe("a", "b+c", "1.0") == r"cpe:2.3:a:a:b\+c:1.0:*:*:*:*:*:*:*"
    assert cve.score({"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}], "other": [{}]}}) == 7.5


def test_cve_lookup_cached_and_failure(database, monkeypatch):
    calls = []
    monkeypatch.setattr(cve, "fetch", lambda c: calls.append(c) or [{"id": "CVE-2024-1", "score": 9.8}])
    ctx = Context("example.com", IP)
    monkeypatch.setattr(ctx, "sleep", lambda s: None)
    ctx.packages = {("apache", "http_server", "2.4.1", "80/tcp"), ("apache", "http_server", "2.4.1", "HTTP ヘッダー")}
    for _ in range(2):
        r = Result()
        cve.run(ctx, r)
        assert len(r.findings) == 1 and r.findings[0].severity == "medium"
    assert len(calls) == 1

    def fail(c):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(cve, "fetch", fail)
    ctx.packages = {("f5", "nginx", "1.0", "80/tcp")}
    r = Result()
    cve.run(ctx, r)
    assert r.incomplete and not r.findings


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("X-Powered-By", "PHP/8.1.2")
        self.send_header("Set-Cookie", "sid=1; HttpOnly")
        self.end_headers()
        self.wfile.write(b"<title>Apache2 Debian Default Page</title>" if self.path == "/"
                         else b"<address>Apache Server at example.com Port 443</address>")

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_port
    s.shutdown()


def test_web_headers_and_disclosure(server):
    ctx = Context("example.com", "127.0.0.1")
    top = web.fetch("127.0.0.1", server, "example.com")
    missing = web.fetch("127.0.0.1", server, "example.com", "/none")
    r = Result()
    web.check_headers(r, top)
    web.check_disclosure(ctx, r, top, missing)
    assert {"hsts", "header-clickjacking", "header-x-content-type-options", "cookie-sid", "version-disclosure",
            "default-page", "server-signature"} <= keys(r)
    assert ("php", "php", "8.1.2", "HTTP ヘッダー") in ctx.packages


def test_diff_ignores_incomplete_modules():
    a, b = {"module": "tls", "key": "a"}, {"module": "web", "key": "b"}
    status, resolved = diff_findings([b], [a], ["web"], ["web", "tls"])
    assert status == {("web", "b"): "新規"} and resolved == []


def test_progress_from_tool_output():
    text = '<taskprogress task="UDP Scan" time="1" percent="50.00"/><taskprogress task="NSE" time="1" percent="9"/>'
    assert ports.nmap_percent(text, {"UDP Scan": (0, 60), "Service scan": (60, 98)}) == 30
    assert ports.nmap_percent("", {"Scan": (0, 85)}) is None
    assert nikto.nikto_percent("(~5% complete, ~9m left)\n(~35% complete, ~5m left)") == 35
    assert nikto.nikto_percent("Starting up") is None
    assert tls.testssl_percent("") == 0
    assert tls.testssl_percent("Testing protocols\nTesting vulnerabilities\n A (CVE-1)\n B (CVE-2)") == 46


def test_total_progress_is_weighted_and_never_goes_back():
    ctx = Context("example.com", IP, plan=["tcp", "nikto"])
    assert ctx.total() == 0
    ctx.begin("tcp")
    ctx.progress(50)
    ctx.progress(10)
    assert (ctx.percent, ctx.total()) == (50, 20)
    ctx.begin("nikto")
    assert (ctx.percent, ctx.total()) == (0, 40)
    ctx.progress(100)
    assert ctx.percent == 99 and ctx.total() <= 99


def test_port_answered_by_router_is_not_reported(monkeypatch):
    ctx = Context("example.com", IP)
    monkeypatch.setattr(ctx, "run", lambda args, timeout, watch=None, tty=False: (0, NMAP))
    monkeypatch.setattr(ports, "intercepted", lambda numbers: [3306])
    result = Result()
    ports.run_tcp(ctx, result)
    assert ctx.open_ports == [22] and not result.findings
    assert any(c.name == "3306/tcp" and c.result == "warn" for c in result.checks)


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap がない")
def test_real_nmap_reports_progress():
    """nmap は端末がないと進捗を出さないため、実物で確認する。"""
    ctx = Context("localhost", "127.0.0.1")
    ports._nmap(ctx, Result(), ["-sT", "-p", "1-2800", "--min-rate", "400", "--max-rate", "400"], 30,
                {"Scan": (0, 100)})
    assert ctx.percent > 0


def test_specified_dkim_selectors(monkeypatch):
    records = {("sel1._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=AAA"],
               ("old._domainkey.example.com", "TXT"): ["v=DKIM1; p="]}
    r = dns_run(monkeypatch, records, selectors=["sel1", "old", "none"])
    assert {k for k in keys(r) if k.startswith("dkim")} == {"dkim-missing-old", "dkim-missing-none"}
    assert "dkim-not-found" not in keys(dns_run(monkeypatch, records, selectors=["sel1"]))


def test_parse_selectors():
    assert dns_mail.parse_selectors(" Mail, s2._domainkey.example.com  mail 2026.key_a") == ["mail", "s2", "2026.key_a"]
    assert dns_mail.parse_selectors("") == []
    for bad in ("a;id", "$(id)", "-x", "a..b", "<b>", " ".join(f"s{i}" for i in range(11))):
        with pytest.raises(ValueError):
            dns_mail.parse_selectors(bad)


def test_fresh_txt_prefers_authoritative_and_falls_back(monkeypatch):
    monkeypatch.setattr(ownership, "nameservers", lambda d: ["ns1", "ns2"])
    monkeypatch.setattr(ownership, "query", lambda n, t: ["cached"])
    monkeypatch.setattr(ownership, "ask", lambda ns, n: {"records": ["new"] if ns == "ns2" else []})
    assert ownership.fresh_txt("example.com", "x.example.com") == ["new"]
    monkeypatch.setattr(ownership, "ask", lambda ns, n: {"records": []})
    assert ownership.fresh_txt("example.com", "x.example.com") == ["cached"]
