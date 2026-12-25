#!/bin/sh
# Qcc_Gateway 一条命令安装（root）：
#   curl -fsSL https://github.com/qccio/qcc_gateway/releases/latest/download/get.sh | sh
#   带公钥：curl -fsSL …/get.sh | sh -s -- -k /root/wang.dsapublic
# 参数同 install.sh。版本与 SHA-256 由 deploy/pack.sh 写入，每个版本固定。
set -e
VERSION=@VERSION@
SHA_x64=@SHA_x64@
SHA_aarch64=@SHA_aarch64@
main() {
  [ "$(id -u)" = 0 ] || { echo "需要 root"; exit 1; }
  case "$(uname -m)" in x86_64|amd64) A=x64; H=$SHA_x64 ;; aarch64|arm64) A=aarch64; H=$SHA_aarch64 ;; *) echo "不支持的处理器 $(uname -m)"; exit 1 ;; esac
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  F=qcc_gateway-$A.tar.gz; echo "下载 Qcc_Gateway $VERSION（$A）…"
  [ -t 2 ] && P=--progress-bar || P=-sS
  for b in "https://github.com/qccio/qcc_gateway/releases/download/v$VERSION" "https://safe.qccio.com/gateway/v$VERSION"; do
    if command -v curl >/dev/null; then curl -fL $P -o "$T/$F" "$b/$F" && break; else wget -qO "$T/$F" "$b/$F" && break; fi
  done
  echo "$H  $T/$F" | sha256sum -c --quiet || { echo "安装包校验失败，没有安装"; exit 1; }
  tar xzf "$T/$F" -C "$T"
  sh "$T/qcc_gateway/install.sh" "$@"
}
# 放在函数里：下载中断时不会执行半个脚本
main "$@"
