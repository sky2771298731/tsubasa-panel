#!/bin/bash
# joy 服务器上以 root 运行：诊断并修复 tsubasa-panel 节点 (10.10.4.0/24) 转发/NAT
# 用法: sudo bash fix-joy-forward.sh
set -u
SUBNET="10.10.0.0/16"  # 覆盖全部面板节点网段，删节点重建换网段也不用改脚本
WAN="$(ip route show default | awk '{print $5; exit}')"
echo "== 修复前 =="
echo "WAN=$WAN  ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
ip -br addr show tsub4 2>/dev/null || echo "tsub4 网卡不存在（节点没在跑？）"
iptables -L FORWARD -v -n --line-numbers 2>/dev/null | head -20
iptables -t nat -L POSTROUTING -v -n --line-numbers 2>/dev/null | head -20

echo "== 应用修复 =="
sysctl -w net.ipv4.ip_forward=1 >/dev/null
mkdir -p /etc/sysctl.d
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-tsubasa-panel.conf
# FORWARD 双向放行，插链首（避开默认 REJECT/DROP 在前）
iptables -C FORWARD -s "$SUBNET" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -s "$SUBNET" -j ACCEPT
iptables -C FORWARD -d "$SUBNET" -j ACCEPT 2>/dev/null || iptables -I FORWARD 2 -d "$SUBNET" -j ACCEPT
# NAT 出口（面板代码只加 FORWARD、不加 MASQUERADE，这里补上；与 tsubasa 自带规则重复也无害）
if [ -n "$WAN" ]; then
  iptables -t nat -C POSTROUTING -s "$SUBNET" -o "$WAN" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$WAN" -j MASQUERADE
fi
# 回程路径 rp_filter 放宽（tun 网卡存在时）
[ -e /proc/sys/net/ipv4/conf/tsub4/rp_filter ] && echo 2 > /proc/sys/net/ipv4/conf/tsub4/rp_filter
# 持久化（有工具才用，没有就跳过，重启后需重跑本脚本）
netfilter-persistent save 2>/dev/null || true

echo "== 修复后 =="
echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
iptables -L FORWARD -v -n --line-numbers | head -10
iptables -t nat -L POSTROUTING -v -n --line-numbers | head -10
echo "完成。Mac 上断开重连 Tsubasa-4，看出口 IP 是否显示 joy 的 IP。"
echo "若仍失败，把上面全部输出发回（不含密码，可放心发）。"
