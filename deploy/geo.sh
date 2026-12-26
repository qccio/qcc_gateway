#!/bin/bash
# 更新离线国家数据（src/main/resources/geo.bin.gz）。来源：DB-IP Lite（https://db-ip.com ，CC BY 4.0，须注明来源），经 ip-location-db 整理。
# 发布时由 GitHub Actions 自动执行；失败时继续使用仓库里已有的数据。
set -euo pipefail
cd "$(dirname "$0")/.."
B=https://github.com/sapics/ip-location-db/releases/download; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for v in 4 6; do f=dbip-country-ipv$v-num.csv
  curl -fsSL --retry 3 -o "$T/$f" "$B/latest/$f"; w=$(curl -fsSL --retry 3 "$B/checksum/$f.sha256" | cut -c1-64)
  h=$( (sha256sum "$T/$f" 2>/dev/null || shasum -a 256 "$T/$f") | cut -c1-64); [ "$h" = "$w" ] || { echo "$f 校验失败"; exit 1; }; done
java -Dfile.encoding=UTF-8 src/main/java/qcc/gateway/Geo.java "$T/dbip-country-ipv4-num.csv" "$T/dbip-country-ipv6-num.csv" src/main/resources/geo.bin.gz
