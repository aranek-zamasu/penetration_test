"""指摘ごとの具体的な対応手順(編集するファイル、設定、コマンド、確認方法)。

Debian / Ubuntu のパッケージの標準的な構成を前提とする。手順は表示するときに組み立てるため、
保存済みの診断結果にも適用される。診断対象から得た文字列は、コマンドに埋め込む前に必ず検査する。
"""
import re
import shlex

SERVER = "サーバーで実行"
DNS = "DNS の管理画面"
LOCAL = "手元の PC で実行"
WEB_NAMES = {"apache": "Apache", "nginx": "nginx"}


def step(title, where, code="", note=""):
    return {"title": title, "where": where, "code": code, "note": note}


def guide(steps, verify="", expect="", caution=""):
    return {"steps": steps, "verify": verify, "expect": expect, "caution": caution}


def record(host, rdtype, value):
    return f"ホスト名: {host}\n種別: {rdtype}\n値: {value}"


class Env:
    """診断結果から分かった環境。"""

    def __init__(self, domain, ip, findings=(), hints=""):
        self.domain, self.ip = domain, ip
        self.keys = {f["key"] for f in findings if f["module"] == "web"}
        text = hints.lower()
        self.web = "nginx" if "nginx" in text and "apache" not in text else "apache"
        self.web_known = "nginx" in text or "apache" in text
        self.note = "" if self.web_known else "Web サーバーの種類を特定できなかったため、Apache の例を示しています。"


# ---- 共通の部品 ----

def web_reload(env):
    if env.web == "nginx":
        return step("構文を確認して反映する", SERVER, "sudo nginx -t && sudo systemctl reload nginx")
    return step("構文を確認して反映する", SERVER, "sudo apache2ctl configtest && sudo systemctl reload apache2",
                "`Syntax OK` と表示されなければ反映されません。表示された行を直してください。")


def find_vhost(env):
    if env.web == "nginx":
        return step("設定ファイルの場所を調べる", SERVER, f"sudo grep -rln '{env.domain}' /etc/nginx/")
    return step("設定ファイルの場所を調べる", SERVER, "sudo apache2ctl -S",
                "80番と443番の行の末尾に、ファイル名と行番号が表示されます。")


def postfix_apply(settings, title="設定を変更する"):
    names = " ".join(s.split(" = ")[0] for s in settings)
    return [
        step("現在の値を控える", SERVER, f"sudo cp -p /etc/postfix/main.cf /etc/postfix/main.cf.bak\npostconf {names}",
             "戻すときは `main.cf.bak` を元の名前にコピーし、Postfix を再起動します。"),
        step(title, "/etc/postfix/main.cf(次のコマンドで書き込まれます)",
             "\n".join(f"sudo postconf -e '{s}'" for s in settings)),
        step("ポート別の上書きがないか調べる", "/etc/postfix/master.cf", f"sudo postconf -P | grep -E '{names.replace(' ', '|')}'",
             "何か表示された場合は、`master.cf` の `-o` の指定が優先されます。その行も同じ値に直してください。"),
        step("構文を確認して反映する", SERVER, "sudo postfix check && sudo systemctl restart postfix"),
    ]


def firewall(port, proto):
    return step("ファイアウォールで閉じる", "/etc/nftables.conf(ufw を使っている場合は ufw)",
                f"# 許可している行を探し、{port} を取り除く\nsudo grep -n 'dport' /etc/nftables.conf\nsudoedit /etc/nftables.conf\n\n"
                "# 構文を確認してから反映する\nsudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf\n\n"
                f"# ufw の場合\nsudo ufw deny {port}/{proto}",
                "SSH の接続を残したまま、別の端末で新しく接続できることを確認してください。"
                "`flush ruleset` を含む設定を読み込むと fail2ban や Docker のルールも消えるため、使っていれば再起動します。")


def certificate(env, names, mail=False):
    listed = " ".join(f"-d {n}" for n in names)
    steps = [
        step("今の証明書と対象の名前を確認する", SERVER, "sudo certbot certificates",
             "`Domains` にある名前は、次のコマンドにもすべて含めてください。含めないと新しい証明書から外れます。"),
        step("必要な名前を含めて発行し直す", SERVER,
             f"sudo certbot --{env.web} --cert-name {env.domain} {listed}",
             "Let's Encrypt と certbot を使う例です。各名前の A レコードがこのサーバーを指し、80番に外から届く必要があります。"
             "ワイルドカード(`*.`)を含む場合は、DNS 認証での発行が必要です。"),
    ]
    if mail:
        live = f"/etc/letsencrypt/live/{env.domain}"
        steps += [
            step("Postfix の証明書を指定する", "/etc/postfix/main.cf(次のコマンドで書き込まれます)",
                 f"sudo postconf -e 'smtpd_tls_cert_file = {live}/fullchain.pem'\n"
                 f"sudo postconf -e 'smtpd_tls_key_file = {live}/privkey.pem'"),
            step("Dovecot の証明書を指定する", "/etc/dovecot/conf.d/10-ssl.conf",
                 f"ssl_cert = <{live}/fullchain.pem\nssl_key = <{live}/privkey.pem",
                 "Dovecot 2.3 までの書き方です。2.4 以降は `ssl_server_cert_file` と `ssl_server_key_file` を使い、`<` は付けません。"),
            step("更新のたびにメールサーバーへ反映する", "/etc/letsencrypt/renewal-hooks/deploy/reload-mail.sh(新規作成)",
                 "#!/bin/sh\nsystemctl reload postfix dovecot"),
            step("実行権限を付けて反映する", SERVER,
                 "sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-mail.sh\nsudo systemctl reload postfix dovecot"),
        ]
    return steps


# ---- DNS ----

def spf(env, f):
    current = f["detail"] if f["detail"].lower().startswith("v=spf1") else ""
    if f["key"] == "spf-multiple":
        return guide([step("登録済みのレコードを確認する", LOCAL, f"nslookup -type=TXT {env.domain}"),
                      step("1つにまとめる", DNS, record("(空欄または @)", "TXT", "v=spf1 <すべての送信元> -all"),
                           "`v=spf1` で始まる行をすべて削除し、それぞれの `ip4:`、`include:` などを1行に並べます。")],
                     f"nslookup -type=TXT {env.domain}", "`v=spf1` の行が1つだけになる")
    if current:
        new = re.sub(r"\s[+~?]?all\b", "", current, flags=re.I) + " -all"
        title, note = "SPF の行を書き換える", f"変更前: `{current}`"
    else:
        new, title = f"v=spf1 mx ip4:{env.ip} -all", "SPF の行を追加する"
        note = "メールを送らないドメインなら、値を `v=spf1 -all` にします。"
    return guide([
        step("送信元を洗い出す", "確認作業", "", "このドメインを差出人にしてメールを送るサーバーや外部サービス(問い合わせフォーム、"
             "メール配信など)をすべて挙げ、値に含まれているか確認します。"),
        step(title, DNS, record("(空欄または @)", "TXT", new), note)],
        f"nslookup -type=TXT {env.domain}", "末尾が `-all` の行が1つだけ表示される",
        "送信元に漏れがあると、正規のメールが拒否されます。不明な場合は、DMARC のレポートで確認してから変更してください。")


def dmarc(env, f):
    rua = f"rua=mailto:dmarc@{env.domain}"
    if f["key"] == "dmarc-missing":
        steps = [step("レポートの受信用アドレスを用意する", "メールサーバー", "",
                      f"`dmarc@{env.domain}` のメールボックスか別名を作ります。ほかの自分のアドレスでもかまいませんが、"
                      "別ドメインのアドレスにする場合は、そのドメイン側にも許可用の DNS レコードが必要です。"),
                 step("監視だけの設定で始める", DNS, record("_dmarc", "TXT", f"v=DMARC1; p=none; {rua}")),
                 step("2〜4週間ほどレポートを確認し、隔離に変える", DNS, record("_dmarc", "TXT", f"v=DMARC1; p=quarantine; {rua}")),
                 step("問題がなければ拒否に変える", DNS, record("_dmarc", "TXT", f"v=DMARC1; p=reject; {rua}"))]
    else:
        current = f["detail"]
        new = [re.sub(r"\b(s?p)\s*=\s*none", rf"\1={p}", current, flags=re.I) for p in ("quarantine", "reject")]
        steps = [step("レポートを確認する", "確認作業", "", "正規の送信元がすべて SPF か DKIM に合格していることを確認します。"),
                 step("隔離に変える", DNS, record("_dmarc", "TXT", new[0]),
                      f"変更前: `{current}`。親ドメインの設定が適用されている場合は、親ドメイン側の `_dmarc` を変更します。"),
                 step("問題がなければ拒否に変える", DNS, record("_dmarc", "TXT", new[1]))]
    return guide(steps, f"nslookup -type=TXT _dmarc.{env.domain}", "登録した値が表示される",
                 "最初から `p=reject` にすると、設定漏れのある正規のメールも届かなくなります。"
                 "`p=none` の間は「監視のみ」という指摘が残ります。")


def dkim_selector(env, f):
    s = f["key"].removeprefix("dkim-missing-")
    return guide([
        step("実際に使っているセレクターを確認する", "このドメインから送ったメールのヘッダー", "",
             f"`DKIM-Signature` の `s=` が `{s}`、`d=` が `{env.domain}` か確認します。違う場合は、ドメインの画面でセレクターを直してください。"),
        step("メールサーバーの設定を確認する", SERVER,
             "sudo grep -nE '^(Selector|KeyFile|KeyTable|SigningTable)' /etc/opendkim.conf\nsudo grep -rn selector /etc/rspamd/local.d/ 2>/dev/null",
             "まだ署名を設定していない場合は、先に OpenDKIM などを導入します。セレクターの欄を空にして診断すると、導入の手順が表示されます。"),
        step("公開鍵を表示する", SERVER, f"sudo find /etc/dkimkeys /etc/opendkim /var/lib/rspamd/dkim -name '*.txt' -o -name '*{s}*' 2>/dev/null",
             "鍵を作ったときの `.txt` ファイルを `sudo cat` で開くと、公開鍵が書かれています。"),
        step("公開鍵を登録する", DNS, record(f"{s}._domainkey", "TXT", "v=DKIM1; k=rsa; p=<公開鍵>"),
             "値が複数の引用符に分かれている場合は、引用符と改行を除き、1行につなげます。")],
        f"nslookup -type=TXT {s}._domainkey.{env.domain}", "`p=` の後に公開鍵が表示される")


def dkim(env, f):
    if f["key"].startswith("dkim-missing-"):
        return dkim_selector(env, f)
    d, keydir = env.domain, f"/etc/dkimkeys/{env.domain}"
    return guide([
        step("すでに署名していないか確認する", SERVER, "postconf smtpd_milters non_smtpd_milters\nsystemctl status opendkim rspamd --no-pager",
             "値が入っているか、どちらかが動いていれば、以降の手順で上書きせず、今の設定で使っているセレクター名を確認してください。"),
        step("OpenDKIM を導入し、鍵を作る", SERVER,
             f"sudo apt update && sudo apt install -y opendkim opendkim-tools\nsudo install -d -o opendkim -g opendkim -m 700 {keydir}\n"
             f"sudo -u opendkim opendkim-genkey -b 2048 -d {d} -s mail -D {keydir}"),
        step("OpenDKIM を設定する", "/etc/opendkim.conf",
             f"Domain    {d}\nSelector  mail\nKeyFile   {keydir}/mail.private\nSocket    inet:8891@localhost",
             "既存の `Socket` の行は、先頭に `#` を付けて無効にします。"),
        step("Postfix から使う", "/etc/postfix/main.cf(次のコマンドで書き込まれます)",
             "sudo postconf -e 'smtpd_milters = inet:localhost:8891'\nsudo postconf -e 'non_smtpd_milters = $smtpd_milters'\n"
             "sudo postconf -e 'milter_default_action = accept'"),
        step("公開鍵を表示する", SERVER, f"sudo cat {keydir}/mail.txt"),
        step("公開鍵を登録する", DNS, record("mail._domainkey", "TXT", "v=DKIM1; h=sha256; k=rsa; p=<表示された公開鍵>"),
             "`mail.txt` では値が複数の `\"...\"` に分かれています。引用符と改行を除き、1行につなげて登録します。"),
        step("反映する", SERVER, "sudo systemctl restart opendkim postfix")],
        f"sudo opendkim-testkey -d {d} -s mail -vvv", "`key OK` と表示される(`key not secure` は DNSSEC が未設定という意味で、問題ありません)",
        "Postfix を使っている場合の例です。DNS に反映されるまで、受信側での署名の検証は失敗します。")


def caa(env, f):
    return guide([
        step("今の認証局を確認する", SERVER, f"openssl s_client -connect {env.domain}:443 -servername {env.domain} </dev/null 2>/dev/null"
             " | openssl x509 -noout -issuer", "`O = Let's Encrypt` 以外なら、その認証局が案内している CAA の値を使います。"),
        step("発行を許可する認証局を登録する", DNS, record("(空欄または @)", "CAA", '0 issue "letsencrypt.org"'),
             "入力欄が分かれている場合は、フラグ `0`、タグ `issue`、値 `letsencrypt.org` です。")],
        f"dig +short CAA {env.domain}", "登録した値が表示される",
        "使っている認証局を入れ忘れると、次の証明書の更新に失敗します。サブドメインで別の認証局を使っている場合は、その分も追加します。")


# ---- Web ----

HEADERS = {
    "hsts": ("Strict-Transport-Security", "max-age=31536000"),
    "header-x-content-type-options": ("X-Content-Type-Options", "nosniff"),
    "header-clickjacking": ("X-Frame-Options", "SAMEORIGIN"),
    "header-referrer-policy": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "header-permissions-policy": ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
}
CSP_KEY = "header-content-security-policy"
CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"


def header_line(env, name, value):
    return f'add_header {name} "{value}" always;' if env.web == "nginx" else f'Header always set {name} "{value}"'


def headers(env, f):
    if f["key"] == CSP_KEY:
        lines = [header_line(env, "Content-Security-Policy-Report-Only", CSP)]
        extra = [step("画面を確認する", "ブラウザの開発者ツール(F12)の Console", "",
                      "各ページを開き、CSP の違反が出たら、必要な読み込み元を値に追加します。"),
                 step("本番の設定に変える", "同じファイル", header_line(env, "Content-Security-Policy", CSP),
                      "ヘッダー名から `-Report-Only` を除きます。試行中は指摘が残ります。")]
        note, caution = "まず、違反を記録するだけの設定で試します。", "いきなり本番の設定にすると、外部のスクリプトや画像が表示されなくなることがあります。"
    else:
        missing = [k for k in HEADERS if k in env.keys] or [f["key"]]
        lines, extra = [header_line(env, *HEADERS[k]) for k in missing], []
        note = "この診断で不足していたヘッダーを、まとめて設定する内容です。一度設定すれば、ほかのヘッダーの指摘にも対応できます。" if len(missing) > 1 else ""
        caution = ("HSTS を設定すると、ブラウザは1年間 HTTPS でしか接続しなくなります。証明書の自動更新が動いていることを先に確認してください。"
                   if "hsts" in missing else "")
    if env.web == "nginx":
        steps = [find_vhost(env), step("443番の server ブロックに追加する", "/etc/nginx/sites-available/ の該当ファイル", "\n".join(lines),
                                      note + "`location` の中に別の `add_header` があると継承されないため、そこにも同じ行が必要です。")]
        steps.append(web_reload(env))
    else:
        steps = [step("すでに設定している場所を調べる", SERVER, "sudo grep -rnE 'Header .*(set|append)' /etc/apache2/",
                      "同じヘッダーの行があれば、追加せずその行を直します。"),
                 step("ヘッダーを追加する", "/etc/apache2/conf-available/security-headers.conf(なければ新規作成)", "\n".join(lines), note),
                 step("モジュールと設定を有効にする", SERVER, "sudo a2enmod headers\nsudo a2enconf security-headers"), web_reload(env)]
    if extra:
        steps += extra + [web_reload(env)]
    return guide(steps, f"curl -sI https://{env.domain}/", "追加したヘッダーが表示される", caution)


def redirect(env, f):
    if env.web == "nginx":
        change = step("80番の server ブロックを置き換える", "/etc/nginx/sites-available/ の該当ファイル",
                      f"server {{\n    listen 80;\n    listen [::]:80;\n    server_name {env.domain} www.{env.domain};\n"
                      f"    return 301 https://{env.domain}$request_uri;\n}}")
    else:
        change = step("80番の VirtualHost に追加する", "/etc/apache2/sites-available/000-default.conf(前の手順で *:80 に表示されたファイル)",
                      f"<VirtualHost *:80>\n    ServerName {env.domain}\n    Redirect permanent / https://{env.domain}/\n</VirtualHost>",
                      "既存の `<VirtualHost *:80>` の中に `Redirect` の行を足します。`*:443` のほうには書かないでください(無限に転送されます)。")
    return guide([find_vhost(env), change, web_reload(env)], f"curl -sI http://{env.domain}/",
                 f"`301` と `Location: https://{env.domain}/` が表示される",
                 "先に HTTPS でサイトが正しく表示されることを確認してください。")


def https_missing(env, f):
    return guide([step("certbot を導入する", SERVER, f"sudo apt update && sudo apt install -y certbot python3-certbot-{env.web}"),
                  step("証明書を発行し、HTTPS を有効にする", SERVER, f"sudo certbot --{env.web} -d {env.domain}",
                       "リダイレクトするか聞かれたら、する(Redirect)を選びます。"),
                  step("443番を許可する", "/etc/nftables.conf(ufw を使っている場合は ufw)", "tcp dport { 80, 443 } accept",
                       "反映: `sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf`。ufw なら `sudo ufw allow 443/tcp`。")],
                 f"curl -sI https://{env.domain}/", "エラーにならず、応答が表示される")


def cert(env, f):
    if f["key"] == "cert-expiring":
        return guide([step("自動更新の予定とログを確認する", SERVER, "systemctl list-timers | grep certbot\nsudo tail -n 50 /var/log/letsencrypt/letsencrypt.log"),
                      step("更新を試す", SERVER, "sudo certbot renew --dry-run", "失敗した場合は、表示された理由(80番に届かない、DNS の誤りなど)を直します。"),
                      step("更新して反映する", SERVER, "sudo certbot renew\n" + web_reload(env)["code"])],
                     "sudo certbot certificates", "`VALID` の残り日数が増えている")
    names = [env.domain] + ([f"www.{env.domain}"] if f["key"] == "cert-www" else [])
    steps = certificate(env, names)
    if f["key"] == "cert-www":
        steps.append(step("www を使わない場合", DNS, "", f"証明書に追加せず、`www.{env.domain}` のレコードを削除してもかまいません。"))
    return guide(steps, f"curl -sI https://{names[-1]}/", "証明書のエラーが出ない")


def disclosure(env, f):
    php = f["package"].lower() == "php"
    if env.web == "nginx":
        steps = [step("バージョンの表示を止める", "/etc/nginx/nginx.conf の http ブロック", "server_tokens off;")]
    else:
        steps = [step("バージョンの表示を止める", "/etc/apache2/conf-available/security.conf", "ServerTokens Prod\nServerSignature Off",
                      "既存の `ServerTokens` と `ServerSignature` の行を書き換えます。"),
                 step("設定を有効にする", SERVER, "sudo a2enconf security")]
    if php or "php" in f["detail"].lower():
        steps.insert(0, step("PHP のバージョン表示を止める", "/etc/php/<バージョン>/apache2/php.ini(php-fpm の場合は fpm/php.ini)", "expose_php = Off",
                             "場所は `ls /etc/php/` で確認できます。php-fpm の場合は、そのサービスも再起動します。"))
    return guide(steps + [web_reload(env)], f"curl -sI https://{env.domain}/ | grep -iE 'server|x-powered-by'\n"
                 f"curl -s https://{env.domain}/selfscan-not-found", "バージョン番号やサーバー名が表示されない")


def default_page(env, f):
    page = "index.nginx-debian.html" if env.web == "nginx" else "index.html"
    return guide([step("公開しているファイルを確認する", SERVER, "ls -la /var/www/html", "初期ページ以外に、不要なファイルやバックアップが残っていないかも確認します。"),
                  step("初期ページを退避し、自分のページに置き換える", "/var/www/html/index.html",
                       f"sudo mv /var/www/html/{page} /root/default-index.html.bak\n"
                       f"echo '<!doctype html><title>{env.domain}</title>' | sudo tee /var/www/html/index.html",
                       "DocumentRoot を変えている場合は、読み替えてください。")],
                 f"curl -s https://{env.domain}/", "初期ページではなく、置き換えた内容が表示される",
                 "ページを消すだけだと、設定によってはファイルの一覧が表示されます。必ず代わりのページを置いてください。")


def cookie(env, f):
    return guide([step("PHP のセッション Cookie(PHPSESSID)の場合", "/etc/php/<バージョン>/apache2/conf.d/99-session.ini(新規作成)",
                       "session.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = Lax",
                       "反映: `sudo systemctl reload apache2`。php-fpm の場合は `fpm/conf.d/` に置き、php-fpm を再起動します。"),
                  step("それ以外の Cookie の場合", "Cookie を発行しているアプリの設定かコード", "Set-Cookie: 名前=値; Path=/; Secure; HttpOnly; SameSite=Lax",
                       "JavaScript から読む必要がある Cookie には `HttpOnly` を付けません。")],
                 f"curl -sI https://{env.domain}/ | grep -i set-cookie", "Secure、HttpOnly、SameSite が付いている",
                 "`SameSite` を付けると、外部サイトからのログイン連携が動かなくなることがあります。動作を確認してください。")


# ---- メールと TLS ----

def plain_auth(env, f):
    return guide(postfix_apply(["smtpd_tls_auth_only = yes"]), f"openssl s_client -starttls smtp -connect {env.domain}:587 -quiet",
                 "接続後に `EHLO test` と入力すると AUTH が表示される。暗号化していない接続では表示されない",
                 "TLS を使わない設定の古いメールソフトは、送信できなくなります。")


def tls(env, f):
    port, _, base = f["key"].partition("-")
    port = int(port)
    mail, imap = port in (25, 465, 587), port in (110, 143, 993, 995)
    starttls = {25: " -t smtp", 587: " -t smtp", 143: " -t imap", 110: " -t pop3"}.get(port, "")
    check = f"testssl -p -S -U{starttls} {env.domain}:{port}"
    expect = "該当の項目が `not offered` か `OK` になる"
    if base.startswith("cert_revocation"):
        return guide([step("証明書の種類を確認する", SERVER, "sudo certbot certificates",
                           "Let's Encrypt など有効期間の短い証明書では、認証局が失効確認用の情報を載せないことがあります。その場合、対応は不要です。")])
    if base.startswith("cert"):
        names = [env.domain, f"mail.{env.domain}"] if mail or imap else [env.domain]
        return guide(certificate(env, names, mail or imap), check, "証明書の項目に問題が表示されない",
                     "メールソフトで指定しているサーバー名を、必ず証明書に含めてください。" if mail or imap else "")
    dovecot = [step("構文を確認して反映する", SERVER, "sudo doveconf -n >/dev/null && sudo systemctl restart dovecot")]
    if base.startswith(("SSLv", "TLS1")) or base in ("BEAST", "POODLE_SSL"):
        caution = "TLS 1.2 に対応していない古い端末やメールソフトは、接続できなくなります。"
        if mail:
            return guide(postfix_apply(["smtpd_tls_protocols = >=TLSv1.2", "smtpd_tls_mandatory_protocols = >=TLSv1.2"],
                                       "TLS 1.2 以上だけを許可する"), check, expect,
                         caution + "`>=` の書き方は Postfix 3.6 以降で使えます(`postconf mail_version` で確認)。")
        if imap:
            return guide([step("TLS 1.2 以上だけを許可する", "/etc/dovecot/conf.d/10-ssl.conf", "ssl_min_protocol = TLSv1.2")] + dovecot, check, expect, caution)
        if env.web == "nginx":
            steps = [step("設定している場所を調べる", SERVER, "sudo grep -rn ssl_protocols /etc/nginx/ /etc/letsencrypt/"),
                     step("表示された行をすべて書き換える", "/etc/nginx/nginx.conf など", "ssl_protocols TLSv1.2 TLSv1.3;")]
        else:
            steps = [step("設定している場所を調べる", SERVER, "sudo grep -rn SSLProtocol /etc/apache2/ /etc/letsencrypt/",
                          "certbot の `options-ssl-apache.conf` を読み込んでいる場合は、そちらが使われます。"),
                     step("表示された行をすべて書き換える", "/etc/apache2/mods-available/ssl.conf など", "SSLProtocol -all +TLSv1.2 +TLSv1.3")]
        return guide(steps + [web_reload(env)], check, expect, caution)
    if base == "BREACH":
        return guide([step("対応が必要か判断する", "確認作業", "", "ログイン機能など、秘密の値と利用者の入力を同じページに含むサイトだけが影響を受けます。静的なページだけなら対応は不要です。"),
                      step("動的なページの圧縮を止める", "該当サイトの 443 番の設定", "gzip off;" if env.web == "nginx" else "SetEnv no-gzip 1",
                           "対象の `location`(Apache では `<Location>`)の中に書きます。"), web_reload(env)], check, expect,
                     "圧縮を止めると転送量が増えます。")
    if base in ("LUCKY13", "SWEET32") or "cipher" in base.lower():
        ciphers = "ECDHE+AESGCM:ECDHE+CHACHA20"
        caution = "古い端末が接続できなくなることがあります。LUCKY13 は、OpenSSL を更新していれば実際の危険は小さく、優先度は低めです。"
        if mail:
            return guide(postfix_apply(["smtpd_tls_mandatory_ciphers = high", "smtpd_tls_ciphers = high", f"tls_high_cipherlist = {ciphers}"],
                                       "安全な暗号方式だけを許可する"), check, expect, caution)
        if imap:
            return guide([step("安全な暗号方式だけを許可する", "/etc/dovecot/conf.d/10-ssl.conf", f"ssl_cipher_list = {ciphers}")] + dovecot, check, expect, caution)
        line = f"ssl_ciphers {ciphers};" if env.web == "nginx" else f"SSLCipherSuite {ciphers}"
        word = line.split()[0]
        return guide([step("設定している場所を調べる", SERVER, f"sudo grep -rn {word} /etc/{'nginx' if env.web == 'nginx' else 'apache2'}/ /etc/letsencrypt/"),
                      step("表示された行を書き換える", "表示されたファイル", line), web_reload(env)], check, expect, caution)
    if base == "secure_client_renego" and mail:
        return guide(postfix_apply(["tls_ssl_options = NO_RENEGOTIATION"]), check, expect)
    service = "postfix" if mail else "dovecot" if imap else "nginx" if env.web == "nginx" else "apache2"
    return guide([step("TLS ライブラリを更新する", SERVER, "sudo apt update && sudo apt install --only-upgrade openssl 'libssl3*'"),
                  step("サービスを再起動する", SERVER, f"sudo systemctl restart {service}")], check, expect,
                 "更新しても残る場合は、生ログで該当の項目を確認してください。")


# ---- 公開ポート ----

# ポート: (編集するファイル, 設定内容, 反映コマンド)
BIND = {
    ("tcp", 3306): ("/etc/mysql/mariadb.conf.d/50-server.cnf(MySQL は /etc/mysql/mysql.conf.d/mysqld.cnf)", "[mysqld]\nbind-address = 127.0.0.1", "sudo systemctl restart mariadb   # MySQL の場合は mysql"),
    ("tcp", 5432): ("/etc/postgresql/<バージョン>/main/postgresql.conf", "listen_addresses = 'localhost'", "sudo systemctl restart postgresql"),
    ("tcp", 6379): ("/etc/redis/redis.conf", "bind 127.0.0.1 -::1\nprotected-mode yes", "sudo systemctl restart redis-server"),
    ("tcp", 11211): ("/etc/memcached.conf", "-l 127.0.0.1\n-U 0", "sudo systemctl restart memcached"),
    ("tcp", 27017): ("/etc/mongod.conf", "net:\n  bindIp: 127.0.0.1", "sudo systemctl restart mongod"),
    ("tcp", 9200): ("/etc/elasticsearch/elasticsearch.yml", "network.host: 127.0.0.1", "sudo systemctl restart elasticsearch"),
    ("tcp", 10050): ("/etc/zabbix/zabbix_agentd.conf(agent2 は zabbix_agent2.conf)", "Server=<Zabbix サーバーの IP>", "sudo systemctl restart zabbix-agent   # agent2 の場合は zabbix-agent2"),
    ("tcp", 110): ("/etc/dovecot/conf.d/10-master.conf", "service pop3-login {\n  inet_listener pop3 {\n    port = 0\n  }\n}", "sudo systemctl restart dovecot"),
    ("tcp", 143): ("/etc/dovecot/conf.d/10-master.conf", "service imap-login {\n  inet_listener imap {\n    port = 0\n  }\n}", "sudo systemctl restart dovecot"),
    ("tcp", 445): ("/etc/samba/smb.conf の [global]", "interfaces = lo\nbind interfaces only = yes", "sudo systemctl restart smbd"),
    ("udp", 53): ("/etc/bind/named.conf.options の options { } の中", "allow-recursion { localhost; };\nallow-query-cache { localhost; };", "sudo named-checkconf && sudo systemctl restart named"),
    ("udp", 161): ("/etc/snmp/snmpd.conf", "agentaddress 127.0.0.1", "sudo systemctl restart snmpd"),
}
BIND["udp", 11211] = BIND["tcp", 11211]
STOP = {
    ("tcp", 21): "vsftpd", ("tcp", 23): "telnet.socket inetd", ("tcp", 111): "rpcbind.socket rpcbind.service",
    ("udp", 111): "rpcbind.socket rpcbind.service", ("tcp", 2049): "nfs-server", ("udp", 69): "tftpd-hpa",
    ("tcp", 3389): "xrdp", ("udp", 137): "nmbd", ("udp", 1900): "minissdpd",
}


def port(env, f):
    _, proto, number = f["key"].split("-")
    number = int(number)
    flag = "t" if proto == "tcp" else "u"
    steps = [step("使っているプログラムを確認する", SERVER, f"sudo ss -ln{flag}p 'sport = :{number}'",
                  "`127.0.0.1` だけで待ち受けていれば、外部には公開されていません。")]
    if (proto, number) in BIND:
        path, text, restart = BIND[proto, number]
        steps += [step("外部からの待ち受けを止める", path, text), step("反映する", SERVER, restart)]
    elif (proto, number) in STOP:
        steps.append(step("使っていなければサービスを止める", SERVER, f"sudo systemctl disable --now {STOP[proto, number]}",
                          "サービス名は環境によって違います。前の手順で表示されたプログラム名に合わせてください。"))
    elif (proto, number) == ("tcp", 2375):
        steps += [step("TCP での待ち受けを探す", SERVER, "sudo grep -rn '2375' /etc/docker/daemon.json /etc/systemd/system/docker.service.d/ /lib/systemd/system/docker.service"),
                  step("tcp:// の指定を削除して反映する", "表示されたファイル", "sudo systemctl daemon-reload && sudo systemctl restart docker",
                       "遠隔から操作する場合は、`docker context create` で SSH 経由にします。")]
    if (proto, number) != ("udp", 53):
        steps.append(firewall(number, proto))
    return guide(steps, f"nmap -Pn -p {number} {env.domain}" if proto == "tcp" else f"sudo nmap -Pn -sU -p {number} {env.domain}",
                 "サーバーの外から実行して、`open` 以外になる" if (proto, number) != ("udp", 53) else "ポートは開いたままでも、外部からの再帰問い合わせが拒否されればよい",
                 "このポートを使っている外部のシステムや利用者がいないか、先に確認してください。")


# ---- ソフトウェアの更新と nikto ----

PACKAGES = {"http_server": "apache2", "apache": "apache2", "nginx": "nginx", "openssh": "openssh-server", "postfix": "postfix",
            "dovecot": "dovecot-core", "mariadb": "mariadb-server", "mysql": "mysql-server", "bind": "bind9", "vsftpd": "vsftpd",
            "exim": "exim4", "redis": "redis-server", "proftpd": "proftpd-core", "openssl": "openssl"}


def update(env, f):
    package = PACKAGES.get(f["package"].lower())
    name = package or "<パッケージ名>"
    ids = [c["id"] for c in f["cves"] if re.fullmatch(r"CVE-\d{4}-\d{4,}", c["id"])]
    steps = [step("導入済みのバージョンと更新の有無を確認する", SERVER, f"sudo apt update\napt policy {name}",
                  "`Installed`(インストールされているバージョン)と `Candidate`(候補)が違えば、更新があります。" + ("" if package else
                  "パッケージ名は `dpkg -S $(command -v <コマンド名>)` で調べられます。"))]
    if ids:
        steps.append(step("CVE が修正済みか確認する", SERVER, f"apt changelog {name} | grep -E '{'|'.join(ids[:8])}'",
                          "表示された CVE は、そのバージョンまでに修正されています。表示されないものは `https://security-tracker.debian.org/tracker/<CVE番号>` で、"
                          "使っている OS の版の状態を確認します(Ubuntu は `https://ubuntu.com/security/<CVE番号>`)。"))
    steps += [step("更新する", SERVER, f"sudo apt install --only-upgrade {name}", "設定ファイルを上書きするか聞かれたら、今のものを残す(N)を選び、差分を確認します。"),
              step("再起動が必要なサービスを確認する", SERVER, "sudo apt install -y needrestart && sudo needrestart"),
              step("今後の更新を自動にする", "/etc/apt/apt.conf.d/20auto-upgrades(次のコマンドで作成されます)",
                   "sudo apt install -y unattended-upgrades\nsudo dpkg-reconfigure -plow unattended-upgrades")]
    return guide(steps, f"apt policy {name}", "`Installed` と `Candidate` が同じになる",
                 "更新後もバージョン番号の上3桁は変わらないことがあり、修正済みでもこの指摘は残る場合があります。CVE が修正済みと確認できれば、対応は完了です。")


def nikto(env, f):
    if f["package"]:
        return update(env, f)
    path = f["key"].partition("-")[2]
    # 診断対象が返した文字列をコマンドや設定に混ぜないため、安全な文字だけの場合に限って使う
    safe = path if re.fullmatch(r"/[A-Za-z0-9._~/-]{0,200}", path) else ""
    if not safe:
        return guide([step("該当の URL を確認する", "ブラウザ", "", "「内容」に表示された URL を開き、意図して公開しているものか確認します。不要なら、該当のファイルや設定を削除します。")])
    steps = [step("実際の応答を確認する", LOCAL, "curl -si " + shlex.quote(f"https://{env.domain}{safe}") + " | head -n 40",
                  "404 や 403、またはトップページと同じ内容が返る場合は誤検出です。対応は不要です。")]
    if safe != "/":
        if env.web == "nginx":
            block = f"location ^~ {safe} {{\n    deny all;\n}}"
        else:
            block = f'<Location "{safe}">\n    Require all denied\n</Location>'
        steps += [find_vhost(env), step("公開する必要がなければアクセスを禁止する", "443番の設定ファイル(前の手順で確認)", block,
                                       "不要なファイルなら、サーバーから削除するほうが確実です。"), web_reload(env)]
    else:
        steps.append(step("指摘の内容に合わせて直す", "Web サーバーの設定", "", "トップページ全体への指摘です。「内容」の説明と参照先を確認し、ヘッダーなどの設定を見直します。"))
    return guide(steps, "curl -sI " + shlex.quote(f"https://{env.domain}{safe}"), "403 か 404 が返る(アクセスを禁止した場合)")


WEB = {"no-https-redirect": redirect, "https-missing": https_missing, "cert-domain": cert, "cert-www": cert, "cert-expiring": cert,
       "version-disclosure": disclosure, "server-signature": disclosure, "default-page": default_page}


def for_finding(env, f):
    """指摘に対応する手順を返す。該当がなければ None。"""
    module, key = f["module"], f["key"]
    if module == "dns":
        for prefix, build in (("spf", spf), ("dmarc", dmarc), ("dkim", dkim), ("caa", caa)):
            if key.startswith(prefix):
                return build(env, f)
    if module == "web":
        if key in HEADERS or key == CSP_KEY:
            return headers(env, f)
        if key.startswith("cookie-"):
            return cookie(env, f)
        return WEB[key](env, f) if key in WEB else None
    if key == "smtp-plain-auth":
        return plain_auth(env, f)
    if module in ("tcp", "udp") and key.startswith("open-"):
        return port(env, f)
    return {"tls": tls, "cve": update, "nikto": nikto}.get(module, lambda *_: None)(env, f)


# ---- 警告と、最後まで確認できなかった項目 ----

def for_step(env, s):
    """警告が出た項目や、最後まで終わらなかった項目の対応手順を [(見出し, 手順)] で返す。"""
    found = []
    routed = [c["name"].split("/")[0] for c in s["checks"] if c["result"] == "warn" and re.fullmatch(r"\d+/tcp", c["name"])]
    if routed:
        found.append((f"{'、'.join(routed)}番が開いているか、サーバー側で確認する", guide(
            [step("待ち受けているプログラムを確認する", SERVER, "\n".join(f"sudo ss -lntp 'sport = :{p}'" for p in routed),
                  "何も表示されなければ、サーバーでは使っていません。対応は不要です。"),
             step("表示された場合", SERVER, "sudo systemctl disable --now <サービス名>", "使っていないサービスなら止めます。")])))
    if s["status"] not in ("partial", "failed"):
        return found
    if s["module"] == "cve":
        found.append(("NVD への照会に失敗したとき", guide(
            [step("しばらく待って再実行する", "この画面", "", "NVD の混雑や回数制限による一時的な失敗が多いためです。"),
             step("続く場合は API キーを設定する", "selfscan のフォルダの .env", "NVD_API_KEY=<取得したキー>",
                  "キーは https://nvd.nist.gov/developers/request-an-api-key で無料で取得できます。"),
             step("反映する", "selfscan のフォルダで実行", "sudo docker compose up -d")])))
    elif s["module"] == "dns":
        found.append(("DNS の問い合わせに失敗したとき", guide(
            [step("手元から問い合わせる", LOCAL, f"nslookup -type=NS {env.domain}\nnslookup -type=TXT {env.domain}", "成功する場合は一時的な失敗です。時間を空けて再実行します。")])))
    else:
        found.append(("途中で遮断されたか調べ、診断元を一時的に許可する", guide(
            [step("診断元の IP アドレスを調べる", LOCAL, "curl -4 https://ifconfig.me", "以降の <診断元IP> を、表示された値に置き換えます。"),
             step("サーバー側の制限と負荷を確認する", SERVER,
                  "sudo nft list ruleset | grep -nE 'limit|drop|<診断元IP>'\nsudo fail2ban-client status\n"
                  "sudo grep -iE 'MaxRequestWorkers|timeout' /var/log/apache2/error.log | tail",
                  "`MaxRequestWorkers` が出ていれば、遮断ではなく Apache の処理数の上限です。`/etc/apache2/mods-available/mpm_event.conf`(または mpm_prefork.conf)の値を、メモリーに余裕がある範囲で増やします。"),
             step("許可を入れるチェーンの名前を調べる", SERVER, "sudo nft list chains", "`hook input` と書かれたテーブル名とチェーン名を、次の手順で使います。"),
             step("一時的に許可する", SERVER, "sudo nft insert rule inet <テーブル名> <チェーン名> ip saddr <診断元IP> accept comment '\"tmp-scan\"'"),
             step("診断を再実行し、終わったら許可を消す", SERVER,
                  "sudo nft -a list ruleset | grep tmp-scan\nsudo nft delete rule inet <テーブル名> <チェーン名> handle <表示された番号>")],
            caution="許可したままにすると、その IP からの攻撃も通ります。診断が終わったら必ず消してください。")))
    return found


def extras(env, ports):
    """指摘ではないが、公開中のポートに合わせて行うとよい対策。"""
    opened = {p["port"] for p in ports}
    found = []
    jails = [text for names, text in (
        ({"22/tcp"}, "[sshd]\nenabled = true"),
        ({"465/tcp", "587/tcp", "25/tcp"}, "[postfix-sasl]\nenabled = true"),
        ({"993/tcp", "143/tcp", "995/tcp", "110/tcp"}, "[dovecot]\nenabled = true")) if names & opened]
    if jails:
        found.append(("ログインの総当たりを遮断する(fail2ban)", guide([
            step("導入する", SERVER, "sudo apt update && sudo apt install -y fail2ban python3-systemd"),
            step("3回失敗した IP を1時間遮断する", "/etc/fail2ban/jail.d/local.conf(新規作成)",
                 "[DEFAULT]\nbackend = systemd\nbanaction = nftables\nmaxretry = 3\nfindtime = 10m\nbantime = 1h\n"
                 "ignoreip = 127.0.0.1/8 ::1 <自分の固定IP>\n\n" + "\n\n".join(jails),
                 "`<自分の固定IP>` は、なければ削除します。"),
            step("構文を確認して反映する", SERVER, "sudo fail2ban-client -t && sudo systemctl enable --now fail2ban && sudo systemctl restart fail2ban")],
            "sudo fail2ban-client status", "有効にした名前が `Jail list` に表示される",
            "`/etc/nftables.conf` に `flush ruleset` があると、読み込み直したときに遮断のルールも消えます。その後に `sudo systemctl restart fail2ban` を実行してください。"
            "自分が遮断されたときは `sudo fail2ban-client unban <IP>` で解除します。")))
    if "22/tcp" in opened:
        found.append(("SSH を鍵認証だけにする", guide([
            step("鍵でログインできることを確認する", LOCAL, f"ssh -o PasswordAuthentication=no <ユーザー名>@{env.domain}", "失敗する場合は、先に公開鍵を登録します。次へ進まないでください。"),
            step("パスワード認証と root のログインを止める", "/etc/ssh/sshd_config.d/00-hardening.conf(新規作成)",
                 "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nMaxAuthTries 3"),
            step("構文を確認して反映する", SERVER, "sudo sshd -t && sudo systemctl reload ssh")],
            "sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin|maxauthtries'", "`no`、`no`、`3` になっている",
            "今の接続を閉じずに、別の端末から新しくログインできることを確認してください。")))
    if "25/tcp" in opened:
        found.append(("オープンリレーになっていないか確認する", guide([
            step("中継の条件を確認する", "/etc/postfix/main.cf", "postconf mynetworks smtpd_relay_restrictions smtpd_recipient_restrictions",
                 "`mynetworks` に `127.0.0.0/8` など自分のサーバー以外の広い範囲がなく、`smtpd_relay_restrictions` に `reject_unauth_destination` か `defer_unauth_destination` があれば適切です。"),
            step("違っていた場合に直す", "/etc/postfix/main.cf(次のコマンドで書き込まれます)",
                 "sudo postconf -e 'mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128'\n"
                 "sudo postconf -e 'smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated reject_unauth_destination'\n"
                 "sudo postfix check && sudo systemctl reload postfix")],
            f"telnet {env.domain} 25\nEHLO test.example\nMAIL FROM:<a@example.com>\nRCPT TO:<b@example.net>\nQUIT",
            "サーバーの外から1行ずつ入力し、`RCPT TO` に対して `554` か `454` の `Relay access denied` が返る")))
    return found


# ---- Markdown の手順書 ----

def to_markdown(g):
    lines = [f"> **注意:** {g['caution']}", ""] if g["caution"] else []
    for i, s in enumerate(g["steps"], 1):
        lines += [f"{i}. **{s['title']}** — {s['where']}", ""]
        if s["code"]:
            lines += ["   ```", *("   " + x for x in s["code"].split("\n")), "   ```", ""]
        if s["note"]:
            lines += ["   " + s["note"], ""]
    if g["verify"]:
        lines += ["**確認:**", "", "```", g["verify"], "```", "", f"期待する結果: {g['expect']}", ""]
    return "\n".join(lines)
