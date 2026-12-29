"""診断の実行管理。同時に実行できるのは1件だけ。"""
import logging
import os
import re
import shlex
import signal
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from . import db, ownership
from .models import Check, Result
from .scanners import cve, dns_mail, nikto, ports, tls, web

log = logging.getLogger(__name__)
# 診断ツールの出力のうち、画面に目立たせて表示する行
ERROR_LINE = re.compile(r"^\W*(error|warning|fatal|failed|quitting|sendto in)\b"
                        r"|not permitted|permission denied|unable to|cannot |can't ", re.I)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# 実行順。後ろの診断は、前の診断で分かったポートやパッケージの情報を使う
MODULES = {
    "dns": ("DNS・メール認証", "SPF、DMARC、DKIM、CAA、DNSSEC", dns_mail.run),
    "tcp": ("TCP ポート", "全ポートのスキャンとサービスの特定", ports.run_tcp),
    "udp": ("UDP ポート", "主要な UDP ポートのスキャン", ports.run_udp),
    "web": ("HTTP", "リダイレクト、証明書、セキュリティヘッダー", web.run),
    "tls": ("TLS", "プロトコル、証明書、既知の脆弱性(testssl)", tls.run),
    "nikto": ("Web 脆弱性", "既知の設定ミスや公開ファイル(nikto)", nikto.run),
    "cve": ("CVE 照合", "判明したバージョンを NVD に照会", cve.run),
}

# 全体の進捗を計算するための、所要時間のおおよその比率
WEIGHTS = {"dns": 2, "tcp": 20, "udp": 8, "web": 1, "tls": 30, "nikto": 30, "cve": 3}


def error_lines(text):
    """ツールの出力からエラーと警告の行を、重複を除いて取り出す。"""
    lines = (x.strip()[:300] for x in text.splitlines() if ERROR_LINE.search(x) and not x.startswith("$ "))
    return list(dict.fromkeys(lines))[:20]


class Cancelled(Exception):
    pass


class CommandTimeout(Exception):
    pass


@dataclass
class Context:
    domain: str
    ip: str
    cancel: threading.Event = field(default_factory=threading.Event)
    # TCP スキャンを実行していなければ None
    open_ports: list | None = None
    # (vendor, product, version, 検出元)
    packages: set = field(default_factory=set)
    # 利用者が指定した DKIM のセレクター
    selectors: list = field(default_factory=list)
    # 進捗の計算用: 実行する項目、実行中の項目、その項目の進捗(%)
    plan: list = field(default_factory=list)
    current: str = ""
    percent: int = 0
    # 最後に進捗が増えた時刻
    advanced: float = field(default_factory=time.monotonic)
    # 実行中の項目のコマンド出力。終わったコマンドの分と、実行中のコマンドの分
    finished_log: str = ""
    live_log: str = ""

    def begin(self, module):
        self.percent, self.current, self.advanced = 0, module, time.monotonic()
        self.finished_log = self.live_log = ""

    def log(self):
        return self.finished_log + self.live_log

    def progress(self, percent):
        """実行中の項目の進捗を更新する。戻ることはなく、終わるまで 100 にはしない。"""
        percent = min(99, int(percent))
        if percent > self.percent:
            self.percent, self.advanced = percent, time.monotonic()

    def total(self):
        """全体の進捗(%)の目安を返す。"""
        if self.current not in self.plan:
            return 0
        weights = [WEIGHTS[m] for m in self.plan]
        i = self.plan.index(self.current)
        return min(99, int((sum(weights[:i]) * 100 + weights[i] * self.percent) / sum(weights)))

    def check_cancel(self):
        if self.cancel.is_set():
            raise Cancelled

    def sleep(self, seconds):
        if self.cancel.wait(seconds):
            raise Cancelled

    def run(self, args, timeout, watch=None, tty=False):
        """外部コマンドを実行し、(終了コード, 出力) を返す。中止と時間切れでは子プロセスごと止める。

        watch には、途中までの出力から進捗(%)か None を返す関数を渡す。
        tty は、端末がないと進捗を出力しないコマンド(nmap)に指定する。
        """
        self.check_cancel()
        command = f"$ {shlex.join(args)}\n"
        self.live_log, name = command, args[0]
        with tempfile.TemporaryFile() as out, _terminal(tty) as terminal:
            if terminal:
                # 新しいセッションの先頭プロセスが開いた端末は、そのセッションの制御端末になる
                args = ["sh", "-c", 'tty=$1; shift; exec "$@" <"$tty"', "sh", terminal, *args]
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            deadline, next_watch = time.monotonic() + timeout, 0
            try:
                while proc.poll() is None:
                    if time.monotonic() > deadline:
                        raise CommandTimeout(f"{name} が {timeout // 60} 分以内に終わりませんでした")
                    self.sleep(0.3)
                    if time.monotonic() > next_watch:
                        next_watch = time.monotonic() + 2
                        # 子プロセスの書き込み位置を動かさないように pread で読む
                        text = ANSI.sub("", os.pread(out.fileno(), 2_000_000, 0).decode("utf-8", "replace"))
                        self.live_log = command + text
                        if watch and (percent := watch(text)) is not None:
                            self.progress(percent)
            finally:
                if proc.poll() is None:
                    _kill(proc)
                # 時間切れや中止でも、それまでの出力を残す
                out.seek(0)
                text = ANSI.sub("", out.read().decode("utf-8", "replace"))
                self.finished_log += f"{command}{text}\n(終了コード {proc.returncode})\n\n"
                self.live_log = ""
            return proc.returncode, text


@contextmanager
def _terminal(needed):
    """擬似端末を用意して、そのパスを返す。"""
    if not needed:
        yield None
        return
    master, slave = os.openpty()
    try:
        yield os.ttyname(slave)
    finally:
        os.close(slave)
        os.close(master)


def _kill(proc):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
            proc.wait(5)
            return
        except subprocess.TimeoutExpired:
            continue
        except ProcessLookupError:
            return


_lock = threading.Lock()
_running = {}


def is_running():
    return bool(_running)


def progress(scan_id):
    """実行中の診断の進捗を返す。実行中でなければ None。"""
    ctx = _running.get(scan_id)
    if not ctx:
        return None
    text = ctx.log()
    return {"total": ctx.total(), "module": ctx.current, "percent": ctx.percent,
            "log": "\n".join(text.splitlines()[-12:])[-3000:], "errors": error_lines(text),
            "idle_minutes": int((time.monotonic() - ctx.advanced) // 60)}


def live_log(scan_id, module):
    """実行中の項目の途中までの出力を返す。実行中でなければ None。"""
    ctx = _running.get(scan_id)
    return ctx.log() if ctx and ctx.current == module else None


def start(target, ip, modules):
    """診断を開始して ID を返す。実行中のものがあれば None。"""
    with _lock:
        if _running:
            return None
        with db.connect() as con:
            scan_id = con.execute(
                "INSERT INTO scans(target_id,ip,status,started_at) VALUES(?,?,'running',?)",
                (target["id"], ip, db.now())).lastrowid
            con.executemany("INSERT INTO steps(scan_id,module,status) VALUES(?,?,'pending')",
                            [(scan_id, m) for m in MODULES if m in modules])
        ctx = Context(target["domain"], ip, plan=[m for m in MODULES if m in modules],
                      selectors=target["selectors"].split())
        _running[scan_id] = ctx
    threading.Thread(target=_work, args=(scan_id, target, ctx), daemon=True).start()
    return scan_id


def cancel(scan_id):
    ctx = _running.get(scan_id)
    if ctx:
        ctx.cancel.set()
    return ctx is not None


def cancel_all():
    for ctx in list(_running.values()):
        ctx.cancel.set()


def _work(scan_id, target, ctx):
    status, error = "done", ""
    try:
        for step in db.rows("SELECT module FROM steps WHERE scan_id=? ORDER BY id", scan_id):
            ctx.check_cancel()
            # 長時間の診断中に所有状況や IP が変わった場合に備え、項目ごとに確認する
            ok, reason = ownership.verify(target["domain"], target["token"], target["nameserver"])
            if not ok:
                raise PermissionError(f"所有確認に失敗したため中断しました: {reason}")
            if ctx.ip not in ownership.public_ips(target["domain"]):
                raise PermissionError("ドメインの IP アドレスが変わったため中断しました")
            if _step(scan_id, step["module"], ctx) != "done":
                status = "partial"
    except Cancelled:
        status, error = "cancelled", "利用者が中止しました"
    except Exception as e:
        log.exception("scan %s failed", scan_id)
        status, error = "failed", str(e) or type(e).__name__
    finally:
        try:
            with db.connect() as con:
                con.execute("UPDATE steps SET status='cancelled' WHERE scan_id=? "
                            "AND status IN ('running','pending')", (scan_id,))
                con.execute("UPDATE scans SET status=?, error=?, finished_at=? WHERE id=?",
                            (status, error, db.now(), scan_id))
        finally:
            _running.pop(scan_id, None)


def _step(scan_id, module, ctx):
    ctx.begin(module)
    db.execute("UPDATE steps SET status='running', started_at=? WHERE scan_id=? AND module=?",
               db.now(), scan_id, module)
    result = Result()
    try:
        # 途中で失敗しても、それまでの結果を残せるように result を渡して書き込ませる
        MODULES[module][2](ctx, result)
        status = "partial" if result.incomplete else "done"
    except Cancelled:
        _save(scan_id, module, "cancelled", ctx, result)
        raise
    except Exception as e:
        log.exception("module %s failed", module)
        result.incomplete = str(e) or type(e).__name__
        status = "partial" if result.checks else "failed"
    _save(scan_id, module, status, ctx, result)
    return status


def _save(scan_id, module, status, ctx, result):
    for line in error_lines(ctx.log()):
        result.checks.append(Check("ツールのエラー・警告", "warn", line))
    result.raw = ctx.log() + result.raw
    result.data["packages"] = sorted(ctx.packages)
    db.save_result(scan_id, module, status, result)
