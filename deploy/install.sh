#!/bin/sh
# 安装或升级 Qcc_Gateway。在解开的安装包目录里执行：
#   sh install.sh [-k 公钥文件] [-a 对外 IP] [-p 端口，默认 9443]
#     -k  Qcc_term 生成的公钥文件（*.dsapublic）。不带也能安装：网关先等待，不监听端口，之后用 qccgw add 放入
# 已经安装过时再次执行 = 升级，保留密钥、公钥和配置。
# 可以重复执行。新版本启动失败会自动退回旧版本。
set -e
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
APP=/opt/qccgateway; DATA=/var/lib/qccgateway; UNIT=qcc-gateway
HERE=$(cd "$(dirname "$0")" && pwd)
die() { echo "错误：$*" >&2; exit 1; }
step() { echo "== $*"; }

# 由 systemd 单独执行的切换步骤：从 Qcc_term 终端升级时，网关重启会断开终端，这一步不能跟着中断
if [ "$1" = --switch ]; then
  new=$2; old=$(readlink "$APP/current" 2>/dev/null || true)
  ln -sfn "$new" "$APP/current.new" && mv -T "$APP/current.new" "$APP/current"
  systemctl daemon-reload; systemctl enable -q $UNIT
  systemctl restart $UNIT || true
  i=0; while [ $i -lt 20 ]; do sleep 2; i=$((i+1)); if "$APP/current/qccgw" check >/dev/null 2>&1; then echo "已切换到 $new"; exit 0; fi; done
  journalctl -u $UNIT -n 30 --no-pager -o cat || true
  if [ -n "$old" ] && [ "$old" != "$new" ]; then
    ln -sfn "$old" "$APP/current.new" && mv -T "$APP/current.new" "$APP/current"; systemctl restart $UNIT
    rm -rf "$new"; echo "新版本没有通过自检，已退回 $old"
  else systemctl disable -q --now $UNIT || true; echo "网关没有通过自检，已停止"; fi
  exit 1
fi

KEY=; HOST=; PORT=9443
while getopts k:a:p: o; do case $o in k) KEY=$OPTARG ;; a) HOST=$OPTARG ;; p) PORT=$OPTARG ;; *) die "用法：sh install.sh [-k 公钥文件] [-a 对外 IP] [-p 端口]" ;; esac; done
[ -z "$KEY" ] || [ -f "$KEY" ] || die "找不到公钥文件 $KEY"
[ "$(id -u)" = 0 ] || die "需要 root"
[ -d /run/systemd/system ] || die "需要使用 systemd 的 Linux"
for c in setpriv runuser setsid getent ss sha256sum tar systemd-run; do command -v $c >/dev/null || die "缺少命令 $c"; done
case "$(uname -m)" in x86_64|amd64) A=x64 ;; aarch64|arm64) A=aarch64 ;; *) die "不支持的处理器 $(uname -m)" ;; esac
[ -f "$HERE/qcc_gateway.jar" ] || die "安装包不完整"
FIRST=0; [ -f "$DATA/gateway.properties" ] || FIRST=1
if [ $FIRST = 1 ]; then
  case "$PORT" in ''|*[!0-9]*) die "端口无效" ;; esac
  ! ss -Hltn "sport = :$PORT" | grep -q . || die "端口 $PORT 已被占用。请先停止占用它的程序，或用 -p 换一个端口"
fi

step "准备文件"
VER=$(sha256sum "$HERE/qcc_gateway.jar" | cut -c1-12); DIR=$APP/versions/$VER
rm -rf "$DIR.tmp"; mkdir -p "$DIR.tmp"
cp "$HERE/qcc_gateway.jar" "$HERE/qccgw" "$HERE/VERSION" "$HERE/gateway_check.sh" "$DIR.tmp/"
if [ -f "$HERE/runtime-$A.tar.gz" ]; then
  mkdir "$DIR.tmp/runtime"; tar xzf "$HERE/runtime-$A.tar.gz" -C "$DIR.tmp/runtime" --strip-components=1 --no-same-owner
  J=$DIR.tmp/runtime/bin/java
else
  # 通过 SSH 执行时 PATH 往往不含手工安装的 JDK，所以也查常见位置
  J=
  for x in "$(command -v java || true)" /usr/local/*25*/bin/java /usr/lib/jvm/*25*/bin/java /opt/*25*/bin/java /usr/java/*25*/bin/java; do
    if [ -n "$x" ] && [ -x "$x" ] && "$x" -version 2>&1 | grep -q '"25'; then J=$(readlink -f "$x"); break; fi
  done
  [ -n "$J" ] || die "安装包不含适合 $A 的 Java，服务器上也没有找到 Java 25"
  case "$J" in /root/*) die "系统 Java 位于 /root 下，网关的低权限进程无法使用" ;; esac
  echo "$J" >"$APP/java"
fi
"$J" -version 2>&1 | grep -q '"25' || die "需要 Java 25：$J"
chmod -R u=rwX,go=rX "$DIR.tmp"; chmod 755 "$APP" "$APP/versions" "$DIR.tmp/qccgw"
rm -rf "$DIR"; mv "$DIR.tmp" "$DIR"
RUN=$DIR/runtime/bin/java; [ -x "$RUN" ] || RUN=$J

mkdir -p "$DATA"; chmod 700 "$DATA"
if [ $FIRST = 1 ]; then
  printf 'port=%s\npublicHost=%s\n' "$PORT" "$HOST" >"$DATA/gateway.properties"
fi
if [ -n "$KEY" ]; then
  "$RUN" -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -jar "$DIR/qcc_gateway.jar" add "$KEY" -c "$DATA/gateway.properties" || { [ $FIRST = 0 ] || rm -f "$DATA/gateway.properties"; die "公钥文件没有通过检查"; }
fi
PORT=$(sed -n 's/^port=//p' "$DATA/gateway.properties"); PORT=${PORT:-9443}

step "注册系统服务"
CMD=$APP/current/runtime/bin/java; [ -x "$DIR/runtime/bin/java" ] || CMD=$J
cat >/etc/systemd/system/$UNIT.service <<UNITEOF
[Unit]
Description=Qcc_Gateway (post-quantum remote administration)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=$CMD -Xmx256m -XX:+UseSerialGC -XX:+DisableAttachMechanism -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -jar $APP/current/qcc_gateway.jar start -c $DATA/gateway.properties
Restart=always
RestartSec=3
# Java 收到 TERM 后正常退出的返回值
SuccessExitStatus=143
# 只结束网关本身：从终端启动的后台服务不受网关重启影响（与 sshd 相同）
KillMode=process
TasksMax=infinity
LimitNOFILE=65536
LimitCORE=0
OOMScoreAdjust=-500
# 没有它，中文文件名会读写失败
Environment=LC_ALL=C.UTF-8

[Install]
WantedBy=multi-user.target
UNITEOF
ln -sfn "$APP/current/qccgw" /usr/local/bin/qccgw

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then step "防火墙 ufw 放行 $PORT"; ufw allow "$PORT/tcp" >/dev/null
elif command -v firewall-cmd >/dev/null && firewall-cmd -q --state 2>/dev/null; then step "防火墙 firewalld 放行 $PORT"; firewall-cmd -q --permanent --add-port="$PORT/tcp"; firewall-cmd -q --reload; fi

step "启动并自检"
cp "$HERE/install.sh" "$DIR/install.sh"
systemctl reset-failed qcc-gateway-switch.service 2>/dev/null || true
if ! systemd-run --quiet --wait --unit=qcc-gateway-switch sh "$DIR/install.sh" --switch "$DIR"; then
  journalctl -u qcc-gateway-switch -n 40 --no-pager -o cat; exit 1
fi
# 只保留当前和上一个版本
ls -1dt "$APP"/versions/* | tail -n +3 | while read -r d; do [ "$d" = "$(readlink "$APP/current")" ] || rm -rf "$d"; done

"$APP/current/qccgw" check
echo "QCC_RESULT $("$APP/current/qccgw" info)"
if ls "$DATA"/authorized/*.dsapublic >/dev/null 2>&1; then echo "安装完成。在 Qcc_term 里添加服务器：粘贴上面 qccgw:// 开头的一行"
else echo "安装完成，等待公钥。用 Qcc_term 导出公钥文件，上传后执行：qccgw add 文件名"; fi
echo "运维命令：qccgw"
