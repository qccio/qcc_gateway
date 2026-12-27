#!/bin/bash
# 一条命令发布网关：提交代码 → 编译自检 → 打包 → 签名 → 推送到 GitHub → 生成下载页。
#   bash deploy/release.sh
#
# 发布密钥（release.key）自动在用户目录和 U 盘根目录里找；放在别处时写在后面：bash deploy/release.sh 路径
# 安装包在本机编译和签名，GitHub 只负责存放：账号被盗时，对方也发布不出能通过验证的版本。
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "错误：$*" >&2; exit 1; }
REPO=qccio/qcc_gateway; JAR=build/libs/qcc_gateway.jar; SRC=src/main/java/qcc/gateway/Release.java
V=$(sed -n 's/.*VERSION = "\([0-9.]*\)".*/\1/p' $SRC); ADDR=$(sed -n 's/.*ADDRESS = "\(Q[0-9A-Za-z]*\)".*/\1/p' $SRC); TAG=v$V
[ -n "$V" ] || die "读不到版本号（Release.VERSION）"
[ -n "$ADDR" ] || die "Release.ADDRESS 是空的：代码还是旧的，请先覆盖更新包"

# ── 准备 ──
KEY=${1:-}
if [ -z "$KEY" ]; then for k in /Volumes/*/release.key "$HOME/release.key"; do if [ -f "$k" ]; then KEY=$k; break; fi; done; fi
[ -f "$KEY" ] || die "找不到发布密钥 release.key。请插上 U 盘，或把路径写在命令后面"
case "$(cd "$(dirname "$KEY")" && pwd -P)/" in "$(pwd -P)"/*) die "发布密钥不能放在工程目录里，会被上传到 GitHub" ;; esac
grep -q "\"$ADDR\"" "$KEY" || die "$KEY 不是 $ADDR 的密钥"
echo "版本 ${V}，发布密钥 $KEY"
if ! command -v gh >/dev/null; then
  command -v brew >/dev/null || die "需要 GitHub 官方工具 gh，请从 https://cli.github.com 安装"
  echo "== 安装 GitHub 官方工具 gh（只有第一次）"; brew install gh
fi
gh auth status >/dev/null 2>&1 || { echo "== 登录 GitHub（只有第一次，按提示在浏览器里确认）"; gh auth login --hostname github.com --git-protocol https --scopes workflow --web; }
if gh release view "$TAG" -R $REPO >/dev/null 2>&1; then die "$TAG 已经发布过。要发布新版本，先修改 Release.VERSION"; fi
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "当前不在 main 分支"
git fetch -q origin main
git merge-base --is-ancestor origin/main HEAD || die "GitHub 上有本机没有的提交，请先在 IDE 里 Pull"

# ── 提交 ──
# 旧的自动发布流程会在打标签时再发布一份没有签名的包
if grep -qs "gh release create" .github/workflows/release.yml; then rm .github/workflows/release.yml; echo "已移除旧的 GitHub 自动发布流程"; fi
git add -A
if ! git diff --cached --quiet; then
  if git diff --cached --name-only --diff-filter=d | grep -iE '\.(key|p12|p8|pem|jks|keystore)$|(^|/)(gateway|mail)\.properties$'; then git reset -q; die "上面的文件可能含有密钥，不能上传"; fi
  echo "== 要提交的改动"; git diff --cached --stat | tail -30
  printf '提交说明（直接回车 = Qcc_Gateway %s；Ctrl+C 取消）: ' "$V"; read -r MSG
  git commit -q -m "${MSG:-Qcc_Gateway $V}"
fi

# ── 编译、签名：任何一步失败，GitHub 上都不会有变化 ──
echo "== 编译和自检"
rm -rf build/classes build/resources build/libs          # 保留 build/jre 里已下载的 Java
bash gradlew -q jar
java -cp $JAR qcc.gateway.test.GatewaySelfTest >build/selftest.log 2>&1 || { grep FAIL build/selftest.log || tail -30 build/selftest.log; die "自检没有通过。完整记录：build/selftest.log"; }
tail -1 build/selftest.log
echo "== 打包（第一次要下载 Java，约 100 MB）"
bash deploy/pack.sh
echo "== 签名（输入 release.key 的密码）"
P="build/dist/qcc_gateway-x64.tar.gz build/dist/qcc_gateway-aarch64.tar.gz"
java -cp $JAR qcc.gateway.Release sign "$KEY" $P
java -cp $JAR qcc.gateway.Release verify $P || die "签名核对没有通过"

echo "== 推送并发布 $TAG"
git push -q origin main
git tag -f "$TAG" HEAD >/dev/null
git push -q --force origin "refs/tags/$TAG"      # 前面已确认这个版本没有发布过，可以纠正打错位置的标签
gh release create "$TAG" -R $REPO --verify-tag --title "$TAG" --generate-notes $P build/dist/qcc_gateway-x64.tar.gz.sig build/dist/qcc_gateway-aarch64.tar.gz.sig build/dist/get.sh
echo "完成：https://github.com/$REPO/releases/tag/$TAG"
