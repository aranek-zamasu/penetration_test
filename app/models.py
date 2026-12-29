"""診断結果のデータ構造と、前回との差分計算。"""
from dataclasses import dataclass, field

SEVERITIES = {"high": "高", "medium": "中", "low": "低", "info": "情報"}
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    """指摘事項。key は前回と比べるための識別子なので、実行ごとに変わる値を含めない。"""
    key: str
    severity: str
    title: str
    detail: str = ""
    remediation: str = ""
    package: str = ""
    version: str = ""
    cves: list = field(default_factory=list)


@dataclass
class Check:
    """確認した項目。result は ok / ng / info / warn / error。"""
    name: str
    result: str
    detail: str = ""


@dataclass
class Result:
    checks: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    raw: str = ""
    # 画面の表に使うデータ(公開ポート、ソフトウェア)
    data: dict = field(default_factory=dict)
    # 最後まで確認できなかった場合に理由を入れる
    incomplete: str = ""

    def ok(self, name, detail=""):
        self.checks.append(Check(name, "ok", detail))

    def info(self, name, detail=""):
        self.checks.append(Check(name, "info", detail))

    def error(self, name, detail=""):
        self.checks.append(Check(name, "error", detail))
        self.incomplete = self.incomplete or f"{name}: {detail}"

    def ng(self, name, finding):
        self.checks.append(Check(name, "ng", finding.title))
        self.findings.append(finding)


def diff_findings(current, previous, current_done, previous_done):
    """前回との差分を返す。

    両方の診断で最後まで完了した項目だけを比べる。途中で終わった項目を「解消」や
    「新規」と誤って表示しないため。
    """
    comparable = set(current_done) & set(previous_done)
    prev_keys = {(f["module"], f["key"]) for f in previous}
    cur_keys = {(f["module"], f["key"]) for f in current}
    status = {}
    for f in current:
        k = (f["module"], f["key"])
        if k in prev_keys:
            status[k] = "継続"
        elif f["module"] in comparable:
            status[k] = "新規"
        else:
            status[k] = "比較不可"
    resolved = [f for f in previous
                if f["module"] in comparable and (f["module"], f["key"]) not in cur_keys]
    return status, resolved
