import pytest
from fastapi.testclient import TestClient

from app import db, ownership, runner

IP = "192.0.2.10"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(ownership, "public_ips", lambda d: [IP])
    monkeypatch.setattr(ownership, "verify", lambda *a: (True, "確認しました"))
    monkeypatch.setattr(ownership, "nameservers", lambda d: ["ns1.example.net", "ns2.example.net"])
    monkeypatch.setattr(ownership, "ask", lambda ns, d: {"ns": ns, "ip": IP, "error": "", "records": [
        ownership.PREFIX + db.row("SELECT token FROM targets")["token"] if ns.startswith("ns1") else "old<i>"]})
    from app.main import app
    with TestClient(app, base_url="http://localhost:8000", headers={"Origin": "http://localhost:8000"},
                    follow_redirects=False) as c:
        yield c
    runner.cancel_all()


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    db.init()
