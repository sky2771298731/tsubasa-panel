#!/bin/bash
# Tsubasa 节点管理面板安装（313 拟态型，在服务器上以 root 运行）
# 用法: sudo DOMAIN=ooo.example.com bash install.sh
# 可选: PANEL_PORT=7444 CERT_FILE=/path/fullchain.cer KEY_FILE=/path/key
#       SLUGGER_BIN=/usr/local/bin/tsubasa-tun-slugger FORCE_TUN=1
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

DOMAIN="${DOMAIN:-}"
PANEL_PORT="${PANEL_PORT:-7444}"
SLUGGER_BIN="${SLUGGER_BIN:-/usr/local/bin/tsubasa-tun-slugger}"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
case "$ARCH" in amd64|arm64) ;; *) echo "不支持的架构: $(uname -m)" >&2; exit 1;; esac

# ---- 1. slugger 313.05 二进制（隔离路径，绝不覆盖 /usr/local/bin/tsubasa-tun）----
# 本包带 amd64/arm64 两份预编译 slugger（上游 AFK-in-RL/tsubasa 锁定
# commit 14fe23b6c97e052e3ea99b532b4bebc17daf7b01 + yamabiko 313.05
# 补丁、go1.27.5 交叉编译），首次安装无需在服务器上编译。按顺序：
#   a) SLUGGER_BIN 已存在且版本为 313.05-yamabiko (wire protocol 2) -> 直接用
#   b) 包内预编译 tsubasa-tun-slugger-linux-$ARCH -> 先按 SHA256SUMS
#      校验哈希、再校验版本后安装
#   c) 都没有或校验不符 -> 大声报错退出（此时尚未动面板服务，旧面板
#      保持原样），绝不静默降级到旧 300.07 二进制。
slugger_ok() {
  [ -x "$1" ] || return 1
  "$1" -version 2>/dev/null | grep -q "313.05-yamabiko" || return 1
  "$1" -version 2>/dev/null | grep -q "wire protocol 2" || return 1
  return 0
}
slugger_sha_ok() {
  # $1=包内文件名；SHA256SUMS 缺失/无对应条目/哈希不符都返回非 0
  [ -f SHA256SUMS ] || return 1
  local expected actual
  expected="$(awk -v f="$1" '$2 == f {print $1; exit}' SHA256SUMS)"
  [ -n "$expected" ] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$1" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$1" | awk '{print $1}')"
  elif command -v openssl >/dev/null 2>&1; then
    actual="$(openssl dgst -sha256 "$1" | awk '{print $NF}')"
  else
    return 1
  fi
  [ "$actual" = "$expected" ]
}
if slugger_ok "$SLUGGER_BIN" && [ "${FORCE_TUN:-}" != "1" ]; then
  echo "已存在 slugger 313.05 二进制: $SLUGGER_BIN ($("$SLUGGER_BIN" -version 2>/dev/null))"
elif [ -f "tsubasa-tun-slugger-linux-$ARCH" ]; then
  if ! slugger_sha_ok "tsubasa-tun-slugger-linux-$ARCH"; then
    echo "错误: 包内 tsubasa-tun-slugger-linux-$ARCH 的 SHA256 与 SHA256SUMS 不符（或清单缺失），已中止，未改动现有面板。" >&2
    exit 1
  fi
  chmod 755 "tsubasa-tun-slugger-linux-$ARCH"
  if ! slugger_ok "./tsubasa-tun-slugger-linux-$ARCH"; then
    echo "错误: 包内 tsubasa-tun-slugger-linux-$ARCH 不是可用的 313.05-yamabiko (wire protocol 2) 二进制，已中止，未改动现有面板。" >&2
    exit 1
  fi
  if [ -f "$SLUGGER_BIN" ]; then
    cp -a "$SLUGGER_BIN" "$SLUGGER_BIN.bak-$(date +%Y%m%d%H%M%S)"
  fi
  install -m 755 "tsubasa-tun-slugger-linux-$ARCH" "$SLUGGER_BIN"
  echo "slugger 313.05 已安装到 $SLUGGER_BIN ($("$SLUGGER_BIN" -version 2>/dev/null))"
else
  echo "错误: 找不到 slugger 313.05 二进制（$SLUGGER_BIN 不存在或版本不对，包内也无 tsubasa-tun-slugger-linux-$ARCH），已中止，未改动现有面板。" >&2
  echo "本包应带 amd64/arm64 预编译 slugger，请重新解压完整安装包后重跑；或把合规的 313.05-yamabiko 二进制复制到 $SLUGGER_BIN 后重跑。" >&2
  echo "注意: 不要把 313 二进制覆盖到 /usr/local/bin/tsubasa-tun，面板与旧二进制分开存放。" >&2
  exit 1
fi

# ---- 2. 面板二进制 ----
if [ -f "tsubasa-panel-linux-$ARCH" ]; then
  install -m 755 "tsubasa-panel-linux-$ARCH" /usr/local/bin/tsubasa-panel
elif [ -f tsubasa-panel ]; then
  install -m 755 tsubasa-panel /usr/local/bin/tsubasa-panel
elif command -v go >/dev/null 2>&1 && [ -f go.mod ]; then
  echo "正在编译 tsubasa-panel..."
  go build -o /usr/local/bin/tsubasa-panel .
else
  echo "错误: 缺少面板二进制 tsubasa-panel-linux-$ARCH，且服务器未安装 Go。" >&2
  exit 1
fi
mkdir -p /etc/tsubasa-panel

# ---- 3. TLS 证书发现（覆盖实际布局，校验 SAN，不覆盖就明确提示）----
CERT_FILE="${CERT_FILE:-}"
KEY_FILE="${KEY_FILE:-}"
CERT_ARGS=""

cert_covers_domain() {
  # $1=cert $2=domain；无 openssl 时返回 2（无法校验）
  command -v openssl >/dev/null 2>&1 || return 2
  local san esc base esc_base re
  san="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null || true)"
  [ -n "$san" ] || return 1
  esc="$(printf '%s' "$2" | sed 's/\./\\./g')"
  re="(^|[[:space:],])DNS:${esc}([[:space:],]|$)"
  base="${2#*.}"
  case "$base" in
    *.*)
      esc_base="$(printf '%s' "$base" | sed 's/\./\\./g')"
      re="(^|[[:space:],])DNS:(${esc}|\\*\\.${esc_base})([[:space:],]|$)"
      ;;
  esac
  printf '%s\n' "$san" | grep -qE "$re"
}

try_cert() {
  # $1=cert $2=key
  [ -f "$1" ] && [ -f "$2" ] || return 1
  if [ -n "$DOMAIN" ]; then
    if cert_covers_domain "$1" "$DOMAIN"; then
      CERT_ARGS="-cert $1 -key $2"
      return 0
    elif [ $? -eq 2 ]; then
      echo "警告: 无 openssl 无法校验 $1 是否覆盖 $DOMAIN，仍启用 HTTPS，请自行确认证书域名。" >&2
      CERT_ARGS="-cert $1 -key $2"
      return 0
    else
      echo "提示: 证书 $1 未覆盖 $DOMAIN，跳过它（不会静默用错证书）。" >&2
      return 1
    fi
  fi
  CERT_ARGS="-cert $1 -key $2"
  return 0
}

if [ -n "$CERT_FILE" ] && [ -n "$KEY_FILE" ]; then
  try_cert "$CERT_FILE" "$KEY_FILE" || echo "警告: 指定的 CERT_FILE/KEY_FILE 不可用。" >&2
fi
if [ -z "$CERT_ARGS" ] && [ -n "$DOMAIN" ]; then
  BASE_DOMAIN="${DOMAIN#*.}"
  # acme.sh 常见布局：/root/cert/fullchain.cer + /root/cert/<域名>.key
  # 以及 /root/cert/<域名>/fullchain.cer、/root/cert/<域名>.cer 等
  for cert in \
    "/root/cert/$DOMAIN/fullchain.cer" \
    "/root/cert/$DOMAIN/fullchain.pem" \
    "/root/cert/fullchain.cer" \
    "/root/cert/$DOMAIN.cer" \
    "/root/cert/$BASE_DOMAIN/fullchain.cer" \
    "/root/cert/fullchain.pem"; do
    [ -f "$cert" ] || continue
    for key in \
      "/root/cert/$DOMAIN.key" \
      "/root/cert/$BASE_DOMAIN.key" \
      "/root/cert/$DOMAIN/$DOMAIN.key" \
      "/root/cert/$DOMAIN/privkey.pem" \
      "/root/cert/privkey.pem" \
      "/root/cert/private.key" \
      "$(dirname "$cert")/$(basename "$cert" .cer).key"; do
      if try_cert "$cert" "$key"; then break 2; fi
    done
  done
fi

# ---- 4. systemd 服务 ----
cat > /etc/systemd/system/tsubasa-panel.service <<UNIT
[Unit]
Description=Tsubasa node panel
After=cloud-final.service network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/tsubasa-panel -listen 0.0.0.0:$PANEL_PORT -data /etc/tsubasa-panel -tsubasa-bin $SLUGGER_BIN -host $DOMAIN $CERT_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

# 面板端口放行（只加面板自己的端口；节点端口由面板按节点逐个加规则）。
# 规则不带 comment：纯协议+端口规则能与 VpsCT 被控端共存，带 comment
# 的规则会让其入站校验 fail-closed（ingress_policy_unsupported）。
# 升级时先删掉旧版带注释的面板端口规则，再确保纯规则存在。
if command -v iptables >/dev/null 2>&1; then
  while iptables -D INPUT -p tcp --dport "$PANEL_PORT" -m comment --comment tsubasa-panel -j ACCEPT 2>/dev/null; do :; done
  iptables -C INPUT -p tcp --dport "$PANEL_PORT" -j ACCEPT 2>/dev/null \
    || iptables -I INPUT -p tcp --dport "$PANEL_PORT" -j ACCEPT
  netfilter-persistent save 2>/dev/null || true
fi

# 节点 tun 地址看护：有些云厂商开机 network 脚本会对所有网卡 ip addr flush，
# 面板节点 tsub<序号> 的 10.10.<序号>.1/24 被冲掉后隧道能握手但无回程路由。
# 每分钟检查并补回（2026-12-22 joy 实测根因）。
cat > /usr/local/bin/tsubasa-addr-watchdog.sh <<'WATCHDOG'
#!/bin/bash
for path in /sys/class/net/tsub*; do
  [ -e "$path" ] || continue
  dev=$(basename "$path"); seq=${dev#tsub}
  case "$seq" in (*[!0-9]*|""|0) continue;; esac
  ip link set "$dev" up 2>/dev/null
  ip addr add "10.10.$seq.1/24" dev "$dev" 2>/dev/null || true
done
WATCHDOG
chmod +x /usr/local/bin/tsubasa-addr-watchdog.sh
cat > /etc/systemd/system/tsubasa-addr-watchdog.service <<'UNIT'
[Unit]
Description=Restore tsubasa panel node tun addresses flushed by boot network scripts
After=network.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/tsubasa-addr-watchdog.sh
UNIT
cat > /etc/systemd/system/tsubasa-addr-watchdog.timer <<'UNIT'
[Unit]
Description=Periodically restore tsubasa tun addresses
[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
Unit=tsubasa-addr-watchdog.service
[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now tsubasa-addr-watchdog.timer
systemctl enable tsubasa-panel
systemctl restart tsubasa-panel
sleep 1
systemctl is-active tsubasa-panel

if [ -n "$CERT_ARGS" ]; then
  echo "已启用 HTTPS（证书: $CERT_ARGS）"
  echo "面板地址: https://${DOMAIN:-<服务器IP>}:$PANEL_PORT"
else
  echo "警告: 未找到覆盖 ${DOMAIN:-该域名} 的证书，面板以明文 HTTP 运行，登录密码与会话不加密！" >&2
  echo "      把证书放到 /root/cert/fullchain.cer + /root/cert/<域名>.key 后重跑本脚本即可启用 HTTPS。" >&2
  echo "面板地址: http://${DOMAIN:-<服务器IP>}:$PANEL_PORT"
fi
echo "管理员账号与 API Token 见 /etc/tsubasa-panel/panel-admin.txt"
echo "提醒: 云安全组需放行 TCP $PANEL_PORT（面板），以及节点端口段 30000-40000 TCP+UDP（每节点占连续 33 端口）"
echo "注意: 全部节点已换成 313 拟态型（Wire v2），旧链接失效，请在面板复制新链接重新导入 slugger v3.3.2 / 官方 313 客户端。"
