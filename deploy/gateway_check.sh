#!/bin/sh
# Qcc_Gateway 自检。只读取，不修改任何东西。用法：
#   sh gateway_check.sh [端口]
# 安装前运行：检查网关端口有没有被占用。安装后运行：检查网关、端口、防火墙、开机自启，并列出全部开放的端口和对应的程序。
# 端口默认取网关配置（没有配置时 9443）。返回值：0 正常，1 有问题。
APP=/opt/qccgateway; DATA=/var/lib/qccgateway; UNIT=qcc-gateway; CONF=$DATA/gateway.properties
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
export LC_ALL=C.UTF-8
[ "$(id -u)" = 0 ] || { echo "需要 root：sudo sh $0"; exit 1; }
command -v ss >/dev/null || { echo "缺少 ss 命令（安装 iproute2 / iproute）"; exit 1; }

BAD=0; WARN=0; MINE=0
ok()   { echo "  [正常] $*"; }
warn() { echo "  [注意] $*"; WARN=$((WARN+1)); }
bad()  { echo "  [问题] $*"; BAD=$((BAD+1)); }
conf() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$CONF" 2>/dev/null | tail -1 | tr -d '\r' | sed 's/[[:space:]]*$//'; }

PORT=${1:-$(conf port)}; PORT=${PORT:-9443}
case "$PORT" in *[!0-9]*) echo "端口无效：$PORT"; exit 1 ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || { echo "端口无效：$PORT"; exit 1; }
INSTALLED=0; [ -e "$APP/current/qcc_gateway.jar" ] && INSTALLED=1
HASKEY=0; ls "$DATA"/authorized/*.dsapublic >/dev/null 2>&1 && HASKEY=1

# 一个进程是什么：systemd 服务名，或 jar / 主类 / 命令
what() {
  p=$1; [ -r "/proc/$p/cmdline" ] || { echo "?"; return; }
  u=$(sed -n 's/.*\/\([^/]*\.service\).*/\1/p' "/proc/$p/cgroup" 2>/dev/null | tail -1)
  case "$u" in user@*) u= ;; esac
  c=$(tr '\0' '\n' <"/proc/$p/cmdline" | awk '
    NR==1 { f=$0; b=f; sub(/.*\//,"",b); if (b !~ /^(java|python[0-9.]*|perl|node|bash|dash|sh)$/) exit; next }
    want { r=$0; exit }
    $0=="-jar" { want=1; next }
    $0=="-cp" || $0=="-classpath" || $0=="--class-path" || $0=="-p" { getline; next }
    /^-/ { next }
    { r=$0; exit }
    END { print r=="" ? f : r }')
  echo "${u:+$u  }$(printf %s "$c" | cut -c1-70 | tr -d '\000-\037')"
}
# 输出：协议|端口|范围|pid|程序名。范围 public / lan / local
ports() {
  ss -Hlntup 2>/dev/null | awk '{
    a=$5; port=a; sub(/.*:/,"",port); h=a; sub(/:[^:]*$/,"",h); gsub(/[][]/,"",h); sub(/%.*/,"",h); sub(/^::ffff:/,"",h)
    s="public"
    if (h ~ /^127\./ || h=="::1") s="local"
    else if (h ~ /^10\./ || h ~ /^192\.168\./ || h ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ || h ~ /^fe80:/ || h ~ /^f[cd]/) s="lan"
    pid="-"; n="-"
    if (match($0,/pid=[0-9]+/)) pid=substr($0,RSTART+4,RLENGTH-4)
    if (match($0,/\(\("[^"]*"/)) n=substr($0,RSTART+3,RLENGTH-4)
    print $1 "|" port "|" s "|" pid "|" n
  }' | sort -t'|' -k1,1 -k2,2n -k3,3 -u
}
LIST=$(ports)
OWNER=$(echo "$LIST" | awk -F'|' -v p="$PORT" '$1=="tcp" && $2==p {print $4; exit}')

echo "Qcc_Gateway 自检  $(cat /etc/hostname 2>/dev/null)  $(date '+%Y-%m-%d %H:%M:%S %z')"
echo
echo "1. 网关端口 $PORT"
if [ $INSTALLED = 0 ]; then
  if [ -z "$OWNER" ]; then ok "网关还没有安装，端口空闲，可以使用"
  else bad "网关还没有安装，端口已被占用：$(what "$OWNER")。安装时请换一个：sh -s -- -p 其他端口"; fi
elif [ -z "$OWNER" ]; then
  if [ $HASKEY = 0 ]; then bad "没有监听：还没有放入公钥（qccgw add 公钥文件）"
  else bad "没有监听。Qcc_term 无法连接。查看原因：journalctl -u $UNIT -n 50 --no-pager"; fi
else
  case "$(tr '\0' ' ' <"/proc/$OWNER/cmdline" 2>/dev/null)" in
    *qcc.gateway.GatewayServer*) MINE=1; ok "正在监听，程序是 Qcc_Gateway（pid $OWNER，用户 $(stat -c %U "/proc/$OWNER" 2>/dev/null)）" ;;
    *) bad "被其他程序占用：$(what "$OWNER")（pid $OWNER）。网关无法使用这个端口" ;;
  esac
  L=$(ss -Hlnt "sport = :$PORT" 2>/dev/null | awk '{print $4}')
  case "$L" in
    *'*:'*|*'[::]:'*) ok "IPv4 和 IPv6 都在监听" ;;
    *0.0.0.0:*) warn "只监听 IPv4，不能通过 IPv6 连接" ;;
    *127.*|*'[::1]'*) bad "只监听本机，外面连不上（检查配置 bind）" ;;
    *) warn "只监听指定的地址：$(echo $L)" ;;
  esac
fi

if [ $INSTALLED = 1 ]; then
  echo
  echo "2. 网关服务"
  ok "版本 $(cat "$APP/current/VERSION" 2>/dev/null || echo 未知)"
  if [ "$(systemctl is-active $UNIT 2>/dev/null)" = active ]; then ok "服务正在运行，启动于 $(systemctl show -p ActiveEnterTimestamp --value $UNIT)"; else bad "服务没有运行：qccgw restart"; fi
  if systemctl is-enabled -q $UNIT 2>/dev/null; then ok "已设为开机自启"; else bad "没有设为开机自启，重启后无法连接：systemctl enable $UNIT"; fi
  N=$(systemctl show -p NRestarts --value $UNIT 2>/dev/null); [ "${N:-0}" -gt 0 ] 2>/dev/null && warn "异常退出后自动重启过 $N 次，查看：journalctl -u $UNIT"
  if [ $HASKEY = 1 ]; then
    K=$("$APP/current/qccgw" keys 2>/dev/null | grep -c ' Q')
    if [ "$K" -gt 0 ]; then ok "有效的登录公钥 $K 个"; else bad "公钥文件无效，没有人能登录：qccgw keys"; fi
    # 真实握手：核对 nodeId 与 adminId 的签名，而不只是端口能连上
    if O=$("$APP/current/qccgw" check 2>&1); then ok "加密握手和身份核对正常"; else bad "加密握手失败："; echo "$O" | sed 's/^/         /'; fi
  else bad "没有登录公钥，没有人能登录"; fi
  F=$(df -Pk "$DATA" 2>/dev/null | awk 'NR==2{print int($4/1024)}'); [ -n "$F" ] && { [ "$F" -ge 200 ] && ok "磁盘剩余 $F MB" || warn "磁盘只剩 $F MB，写满后网关可能无法启动"; }
fi

echo
echo "3. 本机防火墙"
FW=0
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
  FW=1; if ufw status | grep -Eq "^$PORT(/tcp)?[[:space:]].*ALLOW"; then ok "ufw 已放行 $PORT"; else bad "ufw 没有放行 $PORT：ufw allow $PORT/tcp"; fi
fi
if command -v firewall-cmd >/dev/null && firewall-cmd -q --state 2>/dev/null; then
  FW=1; if firewall-cmd -q --query-port="$PORT/tcp"; then ok "firewalld 已放行 $PORT"; else bad "firewalld 没有放行 $PORT：firewall-cmd --permanent --add-port=$PORT/tcp && firewall-cmd --reload"; fi
  firewall-cmd -q --permanent --query-port="$PORT/tcp" || warn "firewalld 的永久规则里没有 $PORT，重启后会失效"
fi
if [ $FW = 0 ]; then
  for t in iptables ip6tables; do
    command -v $t >/dev/null || continue
    R=$($t -S INPUT 2>/dev/null) || continue
    case "$R" in *"-P INPUT DROP"*|*"-j DROP"*|*"-j REJECT"*)
      FW=1; if echo "$R" | grep -E -- "-j ACCEPT" | grep -Eq -- "--dports? ([0-9:]+,)*$PORT(,|[[:space:]]|$)"; then ok "$t 有放行 $PORT 的规则"; else warn "$t 有拦截规则，没有看到放行 $PORT，请核对：$t -S INPUT"; fi ;;
    esac
  done
  if [ $FW = 0 ] && command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -q 'hook input.*policy drop'; then
    FW=1; if nft list ruleset | grep -E 'dport.*accept' | grep -Eq "(^|[^0-9])$PORT([^0-9]|$)"; then ok "nftables 有放行 $PORT 的规则"; else warn "nftables 默认拦截，没有看到放行 $PORT，请核对：nft list ruleset"; fi
  fi
fi
[ $FW = 0 ] && ok "没有发现会拦截 $PORT 的规则"
echo "         服务商后台的防火墙和家里的路由器在这里看不到，要从外面测试：nc -vz 服务器地址 $PORT"

echo
echo "4. 正在开放的端口"
show() { # $1 范围
  echo "$LIST" | awk -F'|' -v s="$1" '$3==s' | while IFS='|' read -r pr po _ pi na; do
    m=; [ "$pr" = tcp ] && [ "$po" = "$PORT" ] && [ $MINE = 1 ] && m="   ← 网关，关闭后无法用 Qcc_term 连接"
    d=; [ "$pi" != - ] && d=$(what "$pi")
    printf '    %-4s %-6s %-16s %s%s\n' "$pr" "$po" "$na" "$d" "$m"; done; }
n() { echo "$LIST" | awk -F'|' -v s="$1" '$3==s' | wc -l | tr -d ' '; }
echo "  可能从外网访问（$(n public) 个，不需要的应该关闭或改为只监听 127.0.0.1）："; show public
[ "$(n lan)" = 0 ] || { echo "  只在内网 / 链路本地（$(n lan) 个）："; show lan; }
[ "$(n local)" = 0 ] || { echo "  只在本机（$(n local) 个，外面访问不到）："; show local; }

echo
echo "5. SSH"
S=0
if command -v systemctl >/dev/null; then
  for u in ssh.socket sshd.socket ssh.service sshd.service; do
    [ "$(systemctl show -p Id --value $u 2>/dev/null)" = $u ] && [ "$(systemctl show -p LoadState --value $u 2>/dev/null)" = loaded ] || continue
    a=$(systemctl is-active $u 2>/dev/null); e=$(systemctl is-enabled $u 2>/dev/null); echo "    $u  $a  开机启动：$e"
    [ "$a" = active ] && S=1; [ "$e" = enabled ] && [ $S = 0 ] && S=2
  done
  systemctl is-active -q qcc-ssh-restore.timer 2>/dev/null && warn "SSH 已停止但还没有确认，到时间会自动恢复（qccgw ssh confirm 永久关闭）"
fi
P=$(echo "$LIST" | awk -F'|' '$1=="tcp" && $5 ~ /^sshd/ && $3!="local" {printf "%s ",$2}')
[ -n "$P" ] && echo "    SSH 正在监听端口：$P"

echo
echo "结果：问题 $BAD 个，注意 $WARN 个"
if [ $INSTALLED = 1 ]; then
  if [ $BAD -gt 0 ]; then echo "请先解决上面的 [问题]。解决之前不要关闭 SSH，也不要关闭当前的连接。"
  elif [ $S = 1 ]; then echo "本机检查通过。用 Qcc_term 从外面登录成功、并确认服务商后台的 VNC 可用后，才关闭 SSH。"
  elif [ $S = 2 ]; then echo "SSH 现在停止，但开机会重新启动。"
  else echo "SSH 已关闭，$PORT 是唯一的远程入口：不要停止网关，不要在防火墙里关闭它。"; fi
fi
[ $BAD = 0 ]
