import re
from pathlib import Path

import pytest

from app import guides, runner
from app.models import Finding
from app.scanners.ports import RISKS
from tests.test_app import fake, register, start, wait

APP = Path(guides.__file__).parent


def make(module, key, **extra):
    return {"module": module, "key": key, "detail": "", "package": "", "version": "", "cves": [], **extra}


def env(findings=(), hints="Apache httpd"):
    return guides.Env("example.com", "192.0.2.10", findings, hints)


def text(g):
    return guides.to_markdown(g)


def source_keys(name):
    source = (APP / "scanners" / name).read_text(encoding="utf-8")
    return sorted(set(re.findall(r'Finding\(\s*"([a-z0-9-]*[a-z0-9])"', source)))


CASES = ([("dns", k) for k in source_keys("dns_mail.py")] + [("web", k) for k in source_keys("web.py")]
         + [("web", k) for k in (*guides.HEADERS, guides.CSP_KEY, "cert-domain", "cert-www", "cookie-sid")]
         + [("tcp", "smtp-plain-auth")] + [(p, f"open-{p}-{n}") for (p, n), r in RISKS.items() if r[0] != "info"]
         + [("tls", f"{p}-{b}") for p in (443, 465, 587, 993) for b in ("TLS1", "cert_trust", "cert_revocation", "LUCKY13", "BREACH", "ROBOT")]
         + [("cve", "cve-http_server"), ("nikto", "1-/admin/"), ("nikto", "1-/"), ("dns", "dkim-missing-sel1")])


@pytest.mark.parametrize("module,key", CASES)
@pytest.mark.parametrize("web", ["Apache httpd", "nginx"])
def test_every_finding_has_concrete_steps(module, key, web):
    g = guides.for_finding(env(hints=web), make(module, key))
    assert g and g["steps"] and all(s["title"] and s["where"] for s in g["steps"])
    if web == "nginx":
        assert "a2en" not in text(g) and "apache2ctl" not in text(g)


def test_keys_are_collected_from_source():
    assert "dmarc-missing" in source_keys("dns_mail.py") and "no-https-redirect" in source_keys("web.py")


def test_current_values_are_reflected():
    g = text(guides.for_finding(env(), make("dns", "spf-soft", detail="v=spf1 mx ip4:192.0.2.10 ~all")))
    assert "値: v=spf1 mx ip4:192.0.2.10 -all" in g
    g = text(guides.for_finding(env(), make("dns", "dmarc-none", detail="v=DMARC1; p=none; rua=mailto:a@example.com")))
    assert "値: v=DMARC1; p=quarantine; rua=mailto:a@example.com" in g


def test_missing_headers_are_combined():
    found = [make("web", "header-referrer-policy"), make("web", "header-permissions-policy")]
    g = text(guides.for_finding(env(found), found[0]))
    assert "Referrer-Policy" in g and "Permissions-Policy" in g and "Strict-Transport" not in g


def test_tls_steps_depend_on_port():
    assert "10-ssl.conf" in text(guides.for_finding(env(), make("tls", "993-TLS1")))
    assert "smtpd_tls_protocols" in text(guides.for_finding(env(), make("tls", "465-TLS1")))
    assert "SSLProtocol" in text(guides.for_finding(env(), make("tls", "443-TLS1")))


@pytest.mark.parametrize("path", ["/a;reboot", "/$(id)", "/a'b", "/a\nb", '/a"> x'])
def test_untrusted_values_are_not_put_in_commands(path):
    assert path not in text(guides.for_finding(env(), make("nikto", "1-" + path)))
    cve = make("cve", "cve-x", package="x; reboot", cves=[{"id": "CVE-1'; reboot"}])
    assert "reboot" not in text(guides.for_finding(env(), cve))


def test_warnings_and_extras():
    warn = {"module": "tcp", "status": "done", "checks": [{"name": "21/tcp", "result": "warn", "detail": ""}]}
    assert "sport = :21" in text(guides.for_step(env(), warn)[0][1])
    assert "tmp-scan" in text(guides.for_step(env(), {"module": "nikto", "status": "partial", "checks": []})[0][1])
    assert guides.for_step(env(), {"module": "dns", "status": "done", "checks": []}) == []
    titles = " ".join(t for t, _ in guides.extras(env(), [{"port": "25/tcp"}, {"port": "22/tcp"}]))
    assert "fail2ban" in titles and "SSH" in titles and "オープンリレー" in titles
    assert guides.extras(env(), [{"port": "443/tcp"}]) == []


def test_shown_on_page_and_in_report(client, monkeypatch):
    path = register(client)
    fake(monkeypatch, lambda c, r: r.ng("DMARC", Finding("dmarc-missing", "high", "DMARC が未設定")))
    scan = start(client, path).headers["location"]
    wait(scan)
    assert "ホスト名: _dmarc" in client.get(scan).text
    r = client.get(scan + "/report.md")
    assert "ホスト名: _dmarc" in r.text and "attachment" in r.headers["content-disposition"]
