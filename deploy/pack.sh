#!/bin/bash
# 打安装包（Mac / Linux）：先 ./gradlew jar，再执行
#   bash deploy/pack.sh           正式包：自带 Java 25 JRE（x64 + aarch64），并生成 get.sh
#   bash deploy/pack.sh --no-jre  测试包：不含 Java，使用服务器上已有的 JDK 25
# 产物在 build/dist。正式发布前还要签名：
#   java -cp build/libs/qcc_gateway.jar qcc.gateway.Release sign release.key build/dist/*.tar.gz
set -euo pipefail
cd "$(dirname "$0")/.."
JAR=build/libs/qcc_gateway.jar; [ -f $JAR ] || { echo "先执行 ./gradlew jar"; exit 1; }
VERSION=$(sed -n 's/.*VERSION = "\([0-9.]*\)".*/\1/p' src/main/java/qcc/gateway/Release.java)
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
D=build/dist/qcc_gateway; rm -rf build/dist; mkdir -p build/jre build/dist
pack() { # 名称 [Java 包]
  rm -rf $D; mkdir -p $D; cp $JAR deploy/install.sh deploy/qccgw deploy/gateway_check.sh LICENSE $D/; echo "$VERSION" >$D/VERSION; [ -z "${2:-}" ] || cp "$2" "$D/runtime-$1.tar.gz"
  o=build/dist/qcc_gateway-$1.tar.gz
  # macOS 的 tar 会带扩展属性文件，关闭它
  COPYFILE_DISABLE=1 tar czf $o -C build/dist qcc_gateway; rm -rf $D
  echo "$o  $(du -h $o | cut -f1)  SHA-256 $(sha $o)"
}
if [ "${1:-}" = --no-jre ]; then pack nojre; exit; fi
# Java 25 JRE（Eclipse Temurin）：版本与官方 SHA-256 固定，升级时三行一起改
JV=25.0.5.1+2
SHA_JRE_x64=2edef9e4f81ec5ee426d023336d4cfbd7b4644e99884e7a73a6a867b70b17acf
SHA_JRE_aarch64=c6161dcfb365024fbfbcda265343d562d6f821c78dd8e7aeaeaf294893f6ff8b
for a in x64 aarch64; do
  n=SHA_JRE_$a; want=${!n}; f=build/jre/runtime-$a-$JV.tar.gz
  url="https://github.com/adoptium/temurin25-binaries/releases/download/jdk-${JV/+/%2B}/OpenJDK25U-jre_${a}_linux_hotspot_${JV/+/_}.tar.gz"
  if [ ! -f "$f" ] || [ "$(sha "$f")" != "$want" ]; then echo "下载 Java $JV ($a)…"; curl -fL --retry 3 --progress-bar -o "$f" "$url" || { echo "下载失败：$url"; exit 1; }; fi
  [ "$(sha "$f")" = "$want" ] || { echo "Java $a 校验失败"; exit 1; }
  pack $a "$f"
done
sed -e "s/@VERSION@/$VERSION/" -e "s/@SHA_x64@/$(sha build/dist/qcc_gateway-x64.tar.gz)/" -e "s/@SHA_aarch64@/$(sha build/dist/qcc_gateway-aarch64.tar.gz)/" deploy/get.sh >build/dist/get.sh
echo "build/dist/get.sh  版本 $VERSION"
