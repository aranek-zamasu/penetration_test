"""判明したパッケージのバージョンを NVD に照会する。送るのは製品名とバージョンだけ。"""
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from .. import db
from ..models import Finding

API = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
SHOW = 15


def to_cpe(vendor, product, version):
    update = "*"
    if product == "openssh" and (m := re.fullmatch(r"([\d.]+)(p\d+)", version)):
        version, update = m.groups()
    parts = [re.sub(r"([^A-Za-z0-9_.*-])", r"\\\1", p) for p in (vendor, product, version, update)]
    return "cpe:2.3:a:" + ":".join(parts) + ":*:*:*:*:*:*"


def score(cve):
    metrics = cve.get("metrics", {})
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = [m["cvssData"]["baseScore"] for m in metrics.get(name, []) if "cvssData" in m]
        if values:
            return max(values)
    return 0.0


def fetch(cpe):
    request = urllib.request.Request(API + urllib.parse.urlencode({"cpeName": cpe}) + "&isVulnerable&noRejected",
                                     headers={"User-Agent": "selfscan"})
    if key := os.environ.get("NVD_API_KEY"):
        request.add_header("apiKey", key)
    with urllib.request.urlopen(request, timeout=45) as r:
        data = json.load(r)
    found = [{"id": v["cve"]["id"], "score": score(v["cve"])} for v in data["vulnerabilities"]]
    return sorted(found, key=lambda c: (-c["score"], c["id"]))


def lookup(ctx, cpe):
    limit = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    if cached := db.row("SELECT data FROM cve_cache WHERE cpe=? AND fetched_at>?", cpe, limit):
        return json.loads(cached["data"])
    # API キーなしの上限は30秒に5回
    ctx.sleep(1 if os.environ.get("NVD_API_KEY") else 6.5)
    found = fetch(cpe)
    db.execute("INSERT OR REPLACE INTO cve_cache VALUES(?,?,?)", cpe, db.now(), json.dumps(found))
    return found


def run(ctx, result):
    packages = {}
    for vendor, product, version, source in sorted(ctx.packages):
        packages.setdefault((vendor, product, version), []).append(source)
    if not packages:
        result.info("CVE 照合", "バージョンが分かるパッケージがないため、照合していません。"
                    "脆弱性がないという意味ではないので、サーバー側で更新状況を確認してください")
    for i, ((vendor, product, version), sources) in enumerate(packages.items()):
        ctx.progress(i * 100 / len(packages))
        name = f"{product} {version}"
        try:
            found = lookup(ctx, to_cpe(vendor, product, version))
        except (OSError, ValueError, KeyError) as e:
            result.error(name, f"NVD に照会できませんでした({type(e).__name__})")
            continue
        result.raw += f"{name} [{', '.join(sources)}]: {json.dumps(found)}\n"
        if not found:
            result.ok(name, "該当する CVE は登録されていません")
            continue
        # バージョンからの推定なので、CVSS が高くても「高」にはしない
        result.ng(name, Finding(
            f"cve-{product}", "medium" if found[0]["score"] >= 7 else "low",
            f"{name} に CVE の候補が {len(found)} 件ある(要確認)",
            f"検出元: {', '.join(sources)}。バージョン番号からの推定です。Debian や Ubuntu では、"
            f"番号を変えずに修正済みの場合があります。CVSS の高い順に最大 {SHOW} 件を表示します。",
            "`apt update && apt list --upgradable` で更新を確認し、ディストリビューションの"
            "セキュリティ情報で各 CVE が修正済みか調べる。", product, version, found[:SHOW]))
