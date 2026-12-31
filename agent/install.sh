#!/bin/sh
# selfscan-agent の設置と削除。実行前に中身を確認してください。
#   設置: sudo sh install-selfscan-agent.sh
#   削除: sudo sh install-selfscan-agent.sh --uninstall
#
# 行うこと
#   1. /usr/local/sbin/selfscan-agent を置く(下に全文があります)
#   2. 専用ユーザー selfscan を作る(パスワードなし)
#   3. selfscan 専用の公開鍵を登録する。この鍵ではエージェントの起動だけができ、シェルは使えない
#   4. selfscan に、エージェントだけを root で起動する許可を与える
set -eu
umask 022
AGENT=/usr/local/sbin/selfscan-agent
LOGIN_HOME=/var/lib/selfscan-login
SUDOERS=/etc/sudoers.d/selfscan-agent

[ "$(id -u)" = 0 ] || { echo "sudo を付けて実行してください" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$SUDOERS" "$AGENT"
  if id selfscan >/dev/null 2>&1; then userdel selfscan; fi
  rm -f "$LOGIN_HOME/.ssh/authorized_keys"
  rmdir "$LOGIN_HOME/.ssh" "$LOGIN_HOME" 2>/dev/null || true
  echo "削除しました。適用済みの設定と、/var/lib/selfscan-agent のバックアップは残しています。"
  exit 0
fi

for c in python3 sudo visudo useradd systemctl; do
  command -v "$c" >/dev/null || { echo "$c がありません" >&2; exit 1; }
done

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/agent" <<'SELFSCAN_AGENT_EOF'
@AGENT@
SELFSCAN_AGENT_EOF
cat > "$TMP/key" <<'SELFSCAN_KEY_EOF'
restrict,command="sudo -n /usr/local/sbin/selfscan-agent" @PUBLIC_KEY@
SELFSCAN_KEY_EOF
cat > "$TMP/sudoers" <<'SELFSCAN_SUDOERS_EOF'
Defaults!/usr/local/sbin/selfscan-agent env_keep += "SSH_CONNECTION"
selfscan ALL=(root) NOPASSWD: /usr/local/sbin/selfscan-agent ""
SELFSCAN_SUDOERS_EOF

visudo -cqf "$TMP/sudoers"
id selfscan >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir "$LOGIN_HOME" --shell /bin/sh selfscan
# 専用ユーザー自身が鍵の設定を変えられないように、所有者は root にする
install -d -o root -g root -m 755 "$LOGIN_HOME" "$LOGIN_HOME/.ssh"
install -o root -g root -m 644 "$TMP/key" "$LOGIN_HOME/.ssh/authorized_keys"
install -o root -g root -m 755 "$TMP/agent" "$AGENT"
install -o root -g root -m 440 "$TMP/sudoers" "$SUDOERS"

echo "設置しました。"
if sshd -T 2>/dev/null | grep -qiE '^(allowusers|allowgroups) '; then
  echo "注意: sshd に AllowUsers か AllowGroups の指定があります。selfscan を追加しないと接続できません。"
fi
echo "次の指紋を、selfscan の画面に表示されたものと見比べてください。"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
