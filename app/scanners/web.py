"""HTTP/HTTPS の応答、証明書、セキュリティヘッダーの確認。"""
import http.client
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..models import Finding

BODY_LIMIT = 300_000
# Server / X-Powered-By に出る製品名と CPE の対応
PRODUCTS = {
    "apache": ("apache", "http_server"), "nginx": ("f5", "nginx"), "php": ("php", "php"),
    "openssl": ("openssl", "openssl"), "lighttpd": ("lighttpd", "lighttpd"),
}
DEFAULT_PAGES = ("Apache2 Debian Default Page", "Apache2 Ubuntu Default Page", "Welcome to nginx!",
                 "IIS Windows Server", "Test Page for the Apache HTTP Server")
APACHE_NOTE = "Apache では mod_headers を有効にして設定する。"


class Response:
    def __init__(self, raw, body):
        self.status = raw.status
        self.headers = raw.headers
        self.body = body

    def get(self, name):
        return self.headers.get(name, "")


def _connect(ip, port, host, tls):
    """名前解決をやり直さず、確認済みの IP に接続する。"""
    sock = socket.create_connection((ip, port), timeout=15)
    if tls is None:
        return sock
    try:
        return tls.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def fetch(ip, port, host, path="/", tls=None):
    conn = http.client.HTTPConnection(host, port, timeout=15)
    conn.sock = _connect(ip, port, host, tls)
    try:
        conn.request("GET", path, headers={"User-Agent": "selfscan", "Accept": "*/*", "Connection": "close"})
        raw = conn.getresponse()
        return Response(raw, raw.read(BODY_LIMIT).decode("utf-8", "replace"))
    finally:
        conn.close()


def insecure_context():
    """証明書に問題があっても残りの診断を続けるための設定。検証は別に行う。"""
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def reachable(ip, port):
    try:
        socket.create_connection((ip, port), timeout=8).close()
        return True
    except OSError:
        return False


def is_open(ctx, port):
    return port in ctx.open_ports if ctx.open_ports is not None else reachable(ctx.ip, port)


def run(ctx, result):
    has_http, has_https = is_open(ctx, 80), is_open(ctx, 443)
    if not (has_http or has_https):
        result.info("Web サーバー", "80番と443番に接続できないため、確認する項目がありません")
        return
    if has_http:
        _check_http(ctx, result, has_https)
    ctx.check_cancel()
    if not has_https:
        result.ng("HTTPS", Finding("https-missing", "high", "HTTPS に対応していない",
                                   "443番に接続できません。通信が平文になります。",
                                   "Let's Encrypt などで証明書を取得し、HTTPS を有効にする。"))
        return
    _check_certificate(ctx, result)
    ctx.check_cancel()
    try:
        page = fetch(ctx.ip, 443, ctx.domain, tls=insecure_context())
        missing = fetch(ctx.ip, 443, ctx.domain, "/selfscan-not-found", tls=insecure_context())
    except (OSError, http.client.HTTPException) as e:
        result.error("HTTPS の応答", f"取得できませんでした({type(e).__name__})")
        return
    result.raw += f"GET https://{ctx.domain}/ → {page.status}\n{page.headers}\n"
    check_headers(result, page)
    check_disclosure(ctx, result, page, missing)


def _check_http(ctx, result, has_https):
    try:
        r = fetch(ctx.ip, 80, ctx.domain)
    except (OSError, http.client.HTTPException) as e:
        result.error("HTTP の応答", f"取得できませんでした({type(e).__name__})")
        return
    result.raw += f"GET http://{ctx.domain}/ → {r.status}\n{r.headers}\n"
    if r.status in (301, 302, 303, 307, 308) and urlsplit(r.get("Location")).scheme == "https":
        result.ok("HTTPS へのリダイレクト", f"{r.status} → {r.get('Location')}")
    elif has_https:
        result.ng("HTTPS へのリダイレクト", Finding(
            "no-https-redirect", "medium", "HTTP から HTTPS へリダイレクトしていない",
            f"80番が {r.status} を返します。最初のアクセスが平文になり、盗聴や改ざんを受けるおそれがあります。",
            f"80番の VirtualHost に `Redirect permanent / https://{ctx.domain}/` を設定する。"))


def _check_certificate(ctx, result):
    names = [ctx.domain]
    try:
        # 同じサーバーを指している場合だけ www も確認する
        if ctx.ip in socket.gethostbyname_ex("www." + ctx.domain)[2]:
            names.append("www." + ctx.domain)
    except OSError:
        pass
    for name in names:
        label = f"証明書({name})"
        try:
            with _connect(ctx.ip, 443, name, ssl.create_default_context()) as s:
                cert = s.getpeercert()
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        except ssl.SSLCertVerificationError as e:
            result.ng(label, Finding(
                f"cert-{'domain' if name == ctx.domain else 'www'}", "high" if name == ctx.domain else "medium",
                f"{name} の証明書を検証できない", e.verify_message or str(e),
                f"`{name}` を含む有効な証明書を発行し、中間証明書も設定する。使っていない名前なら DNS から削除する。"))
        except OSError as e:
            result.error(label, f"TLS で接続できませんでした({type(e).__name__})")
        else:
            if days < 14:
                result.ng(label, Finding("cert-expiring", "medium", "証明書の期限が近い", f"残り {days} 日です。",
                                         "certbot などの自動更新が動いているか確認する。"))
            else:
                result.ok(label, f"有効(残り {days} 日)")


def check_headers(result, page):
    csp = page.get("Content-Security-Policy")
    m = re.search(r"max-age=\"?(\d+)", page.get("Strict-Transport-Security"))
    age = int(m.group(1)) if m else 0
    if age >= 15_552_000:
        result.ok("HSTS", page.get("Strict-Transport-Security"))
    else:
        result.ng("HSTS", Finding(
            "hsts", "medium" if not age else "low", "HSTS が未設定か、期間が短い",
            f"現在の値: {page.get('Strict-Transport-Security') or 'なし'}",
            "`Strict-Transport-Security: max-age=31536000` を返す。" + APACHE_NOTE))
    rules = [
        ("X-Content-Type-Options", page.get("X-Content-Type-Options").lower().strip() == "nosniff",
         "ファイルの種類を誤認させる攻撃を受けやすくなります。", "`X-Content-Type-Options: nosniff` を返す。"),
        ("クリックジャッキング対策", bool(page.get("X-Frame-Options")) or "frame-ancestors" in csp,
         "他のサイトに埋め込まれ、意図しない操作をさせられるおそれがあります。",
         "`Content-Security-Policy: frame-ancestors 'self'` か `X-Frame-Options: SAMEORIGIN` を返す。"),
        ("Content-Security-Policy", bool(csp), "XSS があった場合の被害を抑えられません。",
         "読み込み元を制限する CSP を設定する。まず Report-Only で影響を確認する。"),
        ("Referrer-Policy", bool(page.get("Referrer-Policy")), "リンク先に URL の情報が渡ることがあります。",
         "`Referrer-Policy: strict-origin-when-cross-origin` を返す。"),
        ("Permissions-Policy", bool(page.get("Permissions-Policy")), "カメラや位置情報などの利用を制限していません。",
         "使わない機能を無効にする。例: `Permissions-Policy: camera=(), microphone=(), geolocation=()`"),
    ]
    for name, good, risk, fix in rules:
        if good:
            result.ok(name, "設定あり")
        else:
            result.ng(name, Finding("header-" + re.sub(r"[^A-Za-z-]", "", name).lower() if name.isascii()
                                    else "header-clickjacking", "low", f"{name} が未設定", risk, fix + APACHE_NOTE))
    for cookie in page.headers.get_all("Set-Cookie") or []:
        name = cookie.split("=", 1)[0].strip()
        attrs = {a.split("=")[0].strip().lower() for a in cookie.split(";")[1:]}
        lacking = [a for a in ("Secure", "HttpOnly", "SameSite") if a.lower() not in attrs]
        if lacking:
            result.ng(f"Cookie {name}", Finding(
                f"cookie-{name}", "low", f"Cookie「{name}」の属性が不足している", "不足: " + ", ".join(lacking),
                "セッション用の Cookie には Secure、HttpOnly、SameSite を付ける。"))
        else:
            result.ok(f"Cookie {name}", "Secure、HttpOnly、SameSite あり")


def check_disclosure(ctx, result, page, missing):
    banner = " ".join(filter(None, (page.get("Server"), page.get("X-Powered-By"))))
    versions = re.findall(r"([A-Za-z_-]+)/(\d[\w.]*)", banner)
    for name, version in versions:
        if name.lower() in PRODUCTS:
            ctx.packages.add((*PRODUCTS[name.lower()], version, "HTTP ヘッダー"))
    if versions:
        result.ng("バージョン情報の公開", Finding(
            "version-disclosure", "low", "HTTP ヘッダーでバージョンを公開している", banner,
            "Apache では `ServerTokens Prod`、PHP では `expose_php = Off` を設定する。",
            versions[0][0], versions[0][1]))
    else:
        result.ok("バージョン情報の公開", f"バージョンは含まれません({banner or 'ヘッダーなし'})")
    default = next((t for t in DEFAULT_PAGES if t in page.body), None)
    if default:
        result.ng("初期ページ", Finding("default-page", "low", "Web サーバーの初期ページを公開している", default,
                                   "コンテンツを公開するか、不要なら 403 や 404 を返す。"))
    else:
        result.ok("初期ページ", "既知の初期ページではありません")
    if re.search(r"<address>.*Server at .* Port \d+</address>", missing.body):
        result.ng("エラーページ", Finding("server-signature", "low", "エラーページにサーバー情報が出ている",
                                     "404 のページにサーバー名とポートが表示されます。",
                                     "Apache では `ServerSignature Off` を設定する。"))
    else:
        result.ok("エラーページ", "サーバー情報は表示されません")
    m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,100})", page.body, re.I)
    if m:
        result.info("使用しているソフトウェア", m.group(1))
