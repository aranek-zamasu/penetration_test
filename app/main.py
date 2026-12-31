"""画面とルーティング。"""
import json
import re
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import dns.exception
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import db, guides, ownership, remote, runner
from .models import SEVERITIES, SEVERITY_ORDER, diff_findings
from .scanners import dns_mail

BASE = Path(__file__).parent
STATUS = {"running": "実行中", "done": "完了", "partial": "一部未完了", "failed": "失敗",
          "cancelled": "中止", "pending": "待機中"}
APPLY_STATUS = {"applying": "処理中か中断", "applied": "適用済み", "reverted": "失敗したため元に戻しました", "failed": "失敗",
                "rolled-back": "取り消し済み", "revert-failed": "元に戻せませんでした(要確認)"}


@asynccontextmanager
async def lifespan(app):
    db.init()
    yield
    runner.cancel_all()


app = FastAPI(title="selfscan", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def protect(request: Request, call_next):
    # 他のサイトから診断を開始されないように、同じ画面からの POST だけを受け付ける
    if request.method not in ("GET", "HEAD"):
        if urlsplit(request.headers.get("origin", "")).netloc != request.headers.get("host"):
            return PlainTextResponse("不正なリクエスト元です", status_code=403)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    # no-referrer にすると POST の Origin が null になり、上の確認を通らなくなる
    response.headers["Referrer-Policy"] = "same-origin"
    return response


# DNS リバインディング対策
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(BASE / "templates")
templates.env.filters["localtime"] = lambda t: (
    datetime.fromisoformat(t).astimezone().strftime("%Y-%m-%d %H:%M") if t else "—")
# 対策文などの `...` をコード表示にする(先にエスケープする)
templates.env.filters["code"] = lambda t: Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", str(escape(t))))
templates.env.filters["unixtime"] = lambda t: datetime.fromtimestamp(int(t)).strftime("%Y-%m-%d %H:%M")
templates.env.filters["fingerprint"] = remote.fingerprint
templates.env.globals.update(STATUS=STATUS, APPLY_STATUS=APPLY_STATUS, SEVERITIES=SEVERITIES, MODULES=runner.MODULES, progress=runner.progress)


def page(request, name, status_code=200, **context):
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def get_target(target_id):
    return db.row("SELECT * FROM targets WHERE id=?", target_id) or not_found()


def get_scan(scan_id):
    return db.row("SELECT s.*, t.domain, t.agent_hostkey FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.id=?",
                  scan_id) or not_found()


def not_found():
    raise HTTPException(404, "見つかりません")


def get_findings(scan_id):
    found = db.rows("SELECT * FROM findings WHERE scan_id=?", scan_id)
    for f in found:
        f["cves"] = json.loads(f["cves"])
    return sorted(found, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))


def add_counts(scans):
    for s in scans:
        s["counts"] = {r["severity"]: r["n"] for r in db.rows(
            "SELECT severity, COUNT(*) n FROM findings WHERE scan_id=? GROUP BY severity", s["id"])}
    return scans


def duration(start, end):
    if not start or not end:
        return ""
    seconds = int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds())
    if seconds < 60:
        return f"{seconds}秒"
    return f"{seconds // 60}分{seconds % 60}秒" if seconds < 3600 else f"{seconds // 3600}時間{seconds % 3600 // 60}分"


def trend(scans, height=140, limit=12):
    """履歴の積み上げ棒グラフの座標を計算する。scans は新しい順。"""
    shown = [s for s in scans if s["status"] in ("done", "partial")][:limit][::-1]
    if len(shown) < 2:
        return None
    top = max(sum(s["counts"].values()) for s in shown) or 1
    bars = []
    for i, s in enumerate(shown):
        y, parts = height, []
        for severity in SEVERITIES:
            n = s["counts"].get(severity, 0)
            h = n * height / top
            if n:
                # 色の境目に2pxのすき間を空ける
                parts.append({"severity": severity, "y": round(y - h, 1), "h": round(max(h - 2, 1), 1)})
            y -= h
        time = datetime.fromisoformat(s["started_at"]).astimezone()
        bars.append({"id": s["id"], "x": i * 68, "y": round(y, 1), "parts": parts, "total": sum(s["counts"].values()),
                     "date": time.strftime("%m/%d"), "time": time.strftime("%H:%M"), "partial": s["status"] == "partial",
                     "tip": [f"{time:%Y-%m-%d %H:%M}({STATUS[s['status']]})"]
                     + [f"{name}: {s['counts'].get(key, 0)}件" for key, name in SEVERITIES.items()]})
    return {"bars": bars, "width": len(bars) * 68, "height": height}


def home(request, error="", domain="", status_code=200):
    targets = db.rows("SELECT * FROM targets ORDER BY domain")
    for t in targets:
        t["latest"] = next(iter(add_counts(db.rows(
            "SELECT * FROM scans WHERE target_id=? AND status IN ('done','partial') ORDER BY id DESC LIMIT 1",
            t["id"]))), None)
    scans = db.rows("SELECT s.*, t.domain FROM scans s JOIN targets t ON t.id=s.target_id "
                    "ORDER BY s.id DESC LIMIT 20")
    return page(request, "index.html", status_code, targets=targets, scans=add_counts(scans),
                error=error, domain=domain)


def target_page(request, target, error="", message="", status_code=200, answers=(), mail=(), selectors=None):
    ips, servers = [], []
    try:
        servers = ownership.nameservers(target["domain"])
    except (dns.exception.DNSException, OSError) as e:
        error = error or f"管理ネームサーバーを調べられませんでした({type(e).__name__})"
    if target["verified_at"]:
        try:
            ips = ownership.public_ips(target["domain"])
        except (dns.exception.DNSException, OSError) as e:
            error = error or f"IP アドレスを確認できませんでした({type(e).__name__})"
    scans = db.rows("SELECT * FROM scans WHERE target_id=? ORDER BY id DESC", target["id"])
    return page(request, "target.html", status_code, target=target, ips=ips, scans=add_counts(scans),
                record=ownership.PREFIX + target["token"], error=error, message=message,
                servers=servers, answers=answers, trend=trend(scans), mail=mail,
                selectors=target["selectors"] if selectors is None else selectors,
                running=runner.is_running())


@app.get("/healthz")
def healthz():
    return PlainTextResponse("ok")


@app.get("/")
def index(request: Request):
    return home(request)


@app.post("/targets")
def add_target(request: Request, domain: str = Form("")):
    try:
        name = ownership.normalize_domain(domain)
    except ValueError as e:
        return home(request, str(e), domain, 400)
    existing = db.row("SELECT id FROM targets WHERE domain=?", name)
    target_id = existing["id"] if existing else db.execute(
        "INSERT INTO targets(domain,token,created_at) VALUES(?,?,?)", name, ownership.new_token(), db.now())
    return RedirectResponse(f"/targets/{target_id}", 303)


@app.get("/targets/{target_id}")
def show_target(request: Request, target_id: int):
    return target_page(request, get_target(target_id))


@app.post("/targets/{target_id}/verify")
def verify_target(request: Request, target_id: int, nameserver: str = Form("")):
    target = get_target(target_id)
    ok, message, answers = ownership.inspect(target["domain"], target["token"], nameserver)
    # 診断中の再確認でも同じサーバーを使うため、指定を保存する。登録外のサーバー名は保存しない
    if nameserver and not answers:
        nameserver = target["nameserver"]
    db.execute("UPDATE targets SET verified_at=?, nameserver=? WHERE id=?",
               db.now() if ok else None, nameserver, target_id)
    target = get_target(target_id)
    if ok:
        return target_page(request, target, message=message, answers=answers)
    return target_page(request, target, error=message, status_code=400, answers=answers)


@app.post("/targets/{target_id}/mail")
def check_mail(request: Request, target_id: int, selectors: str = Form("")):
    target = get_target(target_id)
    try:
        names = dns_mail.parse_selectors(selectors)
    except ValueError as e:
        return target_page(request, target, error=str(e), selectors=selectors, status_code=400)
    db.execute("UPDATE targets SET selectors=? WHERE id=?", " ".join(names), target_id)
    target = get_target(target_id)
    try:
        return target_page(request, target, mail=dns_mail.check_mail(target["domain"], names))
    except (dns.exception.DNSException, OSError) as e:
        return target_page(request, target, error=f"DNS の問い合わせに失敗しました({type(e).__name__})", status_code=502)


@app.post("/targets/{target_id}/scans")
def start_scan(request: Request, target_id: int, ip: str = Form(""), confirm: str = Form(""),
               modules: list[str] = Form([])):
    target = get_target(target_id)

    def fail(text, code=400):
        return target_page(request, get_target(target_id), error=text, status_code=code)

    selected = [m for m in runner.MODULES if m in modules]
    if not selected:
        return fail("診断する項目を1つ以上選んでください")
    if confirm != "yes":
        return fail("診断する IP アドレスのサーバーが、自分の管理下にあることを確認してください")
    ok, message = ownership.verify(target["domain"], target["token"], target["nameserver"])
    if not ok:
        db.execute("UPDATE targets SET verified_at=NULL WHERE id=?", target_id)
        return fail(message)
    try:
        if ip not in ownership.public_ips(target["domain"]):
            return fail("IP アドレスが変わりました。表示を確認して、もう一度実行してください")
    except (dns.exception.DNSException, OSError) as e:
        return fail(f"IP アドレスを確認できませんでした({type(e).__name__})")
    scan_id = runner.start(target, ip, selected)
    if scan_id is None:
        return fail("別の診断を実行中です。終わってから開始してください", 409)
    return RedirectResponse(f"/scans/{scan_id}", 303)


def scan_env(scan, steps, findings):
    """対応手順の組み立てに使う環境情報を、検出したソフトウェアとヘッダーから作る。"""
    hints = [p["software"] for s in steps for p in s["data"].get("ports", [])]
    hints += re.findall(r"(?im)^server:.*$", next((s["raw"] for s in steps if s["module"] == "web"), ""))
    return guides.Env(scan["domain"], scan["ip"], findings, " ".join(hints))


@app.get("/scans/{scan_id}/report.md")
def report(scan_id: int):
    scan = get_scan(scan_id)
    steps = db.rows("SELECT * FROM steps WHERE scan_id=? ORDER BY id", scan_id)
    for s in steps:
        s["checks"], s["data"] = json.loads(s["checks"]), json.loads(s["data"])
    findings = get_findings(scan_id)
    env = scan_env(scan, steps, findings)
    lines = [f"# {scan['domain']} 対応手順書", "", f"- 診断日時: {templates.env.filters['localtime'](scan['started_at'])}",
             f"- 対象 IP: {scan['ip']}", f"- 状態: {STATUS[scan['status']]}", f"- 指摘: {len(findings)} 件", "",
             "Debian / Ubuntu の標準的な構成を前提とした手順です。`<...>` は自分の環境に合わせて置き換えてください。", ""]
    for f in findings:
        lines += [f"## 【{SEVERITIES[f['severity']]}】{f['title']}", "", f["detail"], ""]
        g = guides.for_finding(env, f)
        lines += [guides.to_markdown(g) if g else f["remediation"], ""]
    others = [x for s in steps for x in guides.for_step(env, s)]
    others += guides.extras(env, [p for s in steps for p in s["data"].get("ports", [])])
    for title, g in others:
        lines += [f"## 【追加】{title}", "", guides.to_markdown(g), ""]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="{scan["domain"]}-{scan["started_at"][:10]}-{scan_id}.md"'})


@app.get("/scans/{scan_id}")
def show_scan(request: Request, scan_id: int):
    scan = get_scan(scan_id)
    steps = db.rows("SELECT * FROM steps WHERE scan_id=? ORDER BY id", scan_id)
    for s in steps:
        s["checks"], s["data"] = json.loads(s["checks"]), json.loads(s["data"])
        s["duration"] = duration(s["started_at"], s["finished_at"])
    findings = get_findings(scan_id)
    previous = db.row("SELECT * FROM scans WHERE target_id=? AND ip=? AND id<? AND status IN ('done','partial') "
                      "ORDER BY id DESC LIMIT 1", scan["target_id"], scan["ip"], scan_id)
    changes, resolved = {}, []
    if previous:
        done = [s["module"] for s in steps if s["status"] == "done"]
        previous_done = [s["module"] for s in db.rows(
            "SELECT module FROM steps WHERE scan_id=? AND status='done'", previous["id"])]
        changes, resolved = diff_findings(findings, get_findings(previous["id"]), done, previous_done)
    ports = [p for s in steps for p in s["data"].get("ports", [])]
    cves = {(f["package"], f["version"]): f for f in findings if f["module"] == "cve"}
    packages = {}
    for vendor, product, version, source in next(
            (s["data"]["packages"] for s in reversed(steps) if s["data"].get("packages")), []):
        packages.setdefault((product, version), []).append(source)
    software = [{"name": p, "version": v, "sources": ", ".join(src), "finding": cves.get((p, v))}
                for (p, v), src in packages.items()]
    env = scan_env(scan, steps, findings)
    for f in findings:
        f["guide"] = guides.for_finding(env, f)
        f["recipe"] = remote.recipe_for(env, f, findings)
    for s in steps:
        s["guides"] = guides.for_step(env, s)
    results = [c["result"] for s in steps for c in s["checks"]]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    return page(request, "scan.html", scan=scan, steps=steps, findings=findings, counts=counts,
                previous=previous, changes=changes, resolved=resolved, ports=ports, software=software,
                extras=guides.extras(env, ports), fail2ban=remote.fail2ban_for(ports),
                connected=bool(scan["agent_hostkey"]),
                results={r: results.count(r) for r in ("ok", "ng", "error")},
                new=list(changes.values()).count("新規"), elapsed=duration(scan["started_at"], scan["finished_at"]),
                state=scan_state(scan, steps))


def scan_state(scan, steps):
    return scan["status"] + ":" + ",".join(s["status"] for s in steps)


@app.get("/scans/{scan_id}/state")
def get_state(scan_id: int):
    steps = db.rows("SELECT status FROM steps WHERE scan_id=? ORDER BY id", scan_id)
    return JSONResponse({"state": scan_state(get_scan(scan_id), steps), "progress": runner.progress(scan_id)})


@app.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int):
    get_scan(scan_id)
    runner.cancel(scan_id)
    return RedirectResponse(f"/scans/{scan_id}", 303)


@app.post("/scans/{scan_id}/delete")
def delete_scan(scan_id: int):
    scan = get_scan(scan_id)
    if not db.delete_scans("id", scan_id):
        raise HTTPException(409, "実行中の診断は削除できません。先に中止してください")
    return RedirectResponse(f"/targets/{scan['target_id']}", 303)


@app.post("/targets/{target_id}/clear")
def clear_history(request: Request, target_id: int):
    target = get_target(target_id)
    count = db.delete_scans("target_id", target_id)
    return target_page(request, target, message=f"{count} 件の診断結果を削除しました")


@app.get("/scans/{scan_id}/raw/{module}")
def raw_log(scan_id: int, module: str):
    step = db.row("SELECT raw FROM steps WHERE scan_id=? AND module=?", scan_id, module) or not_found()
    live = runner.live_log(scan_id, module)
    return PlainTextResponse(live or step["raw"] or "(ログはありません)")


# ---- サーバーへの適用 ----

def agent_page(request, target, error="", status_code=200, **context):
    try:
        key = remote.public_key()
    except (OSError, subprocess.SubprocessError) as e:
        key, error = "", error or f"専用の鍵を作れませんでした({type(e).__name__})"
    return page(request, "agent.html", status_code, target=target, public_key=key, error=error, **context)


def agent_call(target, request, timeout=60):
    if runner.is_running():
        raise remote.RemoteError("診断の実行中は操作できません。終わってからやり直してください")
    try:
        return remote.call(target, request, timeout)
    except (dns.exception.DNSException, OSError, subprocess.SubprocessError) as e:
        raise remote.RemoteError(f"接続に失敗しました({type(e).__name__})") from None


@app.get("/agent/install.sh")
def agent_script():
    return PlainTextResponse(remote.install_script(), headers={
        "Content-Disposition": 'attachment; filename="install-selfscan-agent.sh"'})


@app.get("/targets/{target_id}/agent")
def show_agent(request: Request, target_id: int):
    return agent_page(request, get_target(target_id))


@app.post("/targets/{target_id}/agent/hostkey")
def agent_hostkey(request: Request, target_id: int, port: int = Form(22), hostkey: str = Form("")):
    target = get_target(target_id)
    if not 1 <= port <= 65535:
        return agent_page(request, target, "ポート番号が正しくありません", 400)
    if not hostkey:
        try:
            return agent_page(request, target, candidate=remote.scan_hostkey(target, port), port=port)
        except (remote.RemoteError, dns.exception.DNSException, OSError) as e:
            return agent_page(request, target, str(e), 502)
    if not remote.HOSTKEY.fullmatch(hostkey):
        return agent_page(request, target, "ホスト鍵の形式が正しくありません", 400)
    db.execute("UPDATE targets SET agent_port=?, agent_hostkey=? WHERE id=?", str(port), hostkey, target_id)
    return agent_info(request, target_id)


@app.post("/targets/{target_id}/agent/forget")
def agent_forget(target_id: int):
    get_target(target_id)
    db.execute("UPDATE targets SET agent_hostkey='' WHERE id=?", target_id)
    return RedirectResponse(f"/targets/{target_id}/agent", 303)


@app.post("/targets/{target_id}/agent/info")
def agent_info(request: Request, target_id: int):
    target = get_target(target_id)
    try:
        return agent_page(request, target, info=agent_call(target, {"action": "info"}))
    except remote.RemoteError as e:
        return agent_page(request, target, str(e), 502)


@app.post("/targets/{target_id}/agent/plan")
def agent_plan(request: Request, target_id: int, recipe: str = Form(""), params: str = Form("{}")):
    target = get_target(target_id)
    try:
        plan = agent_call(target, {"action": "plan", "recipe": recipe, "params": json.loads(params)}, 360)
    except ValueError:
        return agent_page(request, target, "設定の指定が正しくありません", 400)
    except remote.RemoteError as e:
        return agent_page(request, target, str(e), 502)
    return agent_page(request, target, plan=plan, recipe=recipe, params=params)


@app.post("/targets/{target_id}/agent/apply")
def agent_apply(request: Request, target_id: int, recipe: str = Form(""), params: str = Form("{}"), digest: str = Form("")):
    target = get_target(target_id)
    try:
        result = agent_call(target, {"action": "apply", "recipe": recipe, "params": json.loads(params), "hash": digest}, 1500)
    except ValueError:
        return agent_page(request, target, "設定の指定が正しくありません", 400)
    except remote.RemoteError as e:
        return agent_page(request, target, str(e), 502)
    return agent_page(request, target, result=result)


@app.post("/targets/{target_id}/agent/rollback")
def agent_rollback(request: Request, target_id: int, entry: str = Form("")):
    target = get_target(target_id)
    try:
        return agent_page(request, target, result=agent_call(target, {"action": "rollback", "id": entry}, 300))
    except remote.RemoteError as e:
        return agent_page(request, target, str(e), 502)
