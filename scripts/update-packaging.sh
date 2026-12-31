#!/usr/bin/env bash
# 发版后更新各分发渠道的版本号与 SHA256。
# 用法: ./scripts/update-packaging.sh <version> <SHA256SUMS>
#   version    不带 v 前缀，如 1.3.1
#   SHA256SUMS Release 里的校验和文件（dist/SHA256SUMS）
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "用法: $0 <version> <SHA256SUMS>" >&2
  exit 1
fi
VERSION="$1"
SUMS="$2"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

get_sum() {
  local name="nsnali-v${VERSION}-$1"
  awk -v f="$name" '$2 == f || $2 == "*"f {print $1}' "$SUMS" | head -1
}

DARWIN_ARM64=$(get_sum darwin-arm64)
DARWIN_AMD64=$(get_sum darwin-amd64)
LINUX_ARM64=$(get_sum linux-arm64)
LINUX_AMD64=$(get_sum linux-amd64)
WIN_AMD64=$(get_sum windows-amd64.exe)
WIN_ARM64=$(get_sum windows-arm64.exe)

for v in DARWIN_ARM64 DARWIN_AMD64 LINUX_ARM64 LINUX_AMD64 WIN_AMD64 WIN_ARM64; do
  if [ -z "${!v}" ]; then
    echo "缺少 $v 的校验和，请检查 $SUMS 是否包含 v${VERSION} 的全部产物" >&2
    exit 1
  fi
done

python3 - "$ROOT" "$VERSION" "$DARWIN_ARM64" "$DARWIN_AMD64" "$LINUX_ARM64" "$LINUX_AMD64" "$WIN_AMD64" "$WIN_ARM64" <<'PY'
import re, sys, pathlib
root = pathlib.Path(sys.argv[1])
version, darwin_arm64, darwin_amd64, linux_arm64, linux_amd64, win_amd64, win_arm64 = sys.argv[2:9]

# Formula
p = root / "Formula/nsnali.rb"
s = p.read_text()
s = re.sub(r'version "[^"]+"', f'version "{version}"', s)
s = re.sub(r'REPLACE_WITH_DARWIN_ARM64_SHA256', darwin_arm64, s)
s = re.sub(r'REPLACE_WITH_DARWIN_AMD64_SHA256', darwin_amd64, s)
s = re.sub(r'REPLACE_WITH_LINUX_ARM64_SHA256', linux_arm64, s)
s = re.sub(r'REPLACE_WITH_LINUX_AMD64_SHA256', linux_amd64, s)
p.write_text(s)

# Scoop
p = root / "packaging/scoop/nsnali.json"
s = p.read_text()
s = re.sub(r'"version": "[^"]+"', f'"version": "{version}"', s)
s = re.sub(r'releases/download/v[^/]+/', f'releases/download/v{version}/', s)
s = re.sub(r'nsnali-v[^/]+?-(windows-[^#"\s]+)', rf'nsnali-v{version}-\1', s)
s = s.replace("REPLACE_WITH_WINDOWS_AMD64_SHA256", win_amd64)
s = s.replace("REPLACE_WITH_WINDOWS_ARM64_SHA256", win_arm64)
p.write_text(s)

# AUR
p = root / "packaging/aur/PKGBUILD"
s = p.read_text()
s = re.sub(r'^pkgver=.*$', f'pkgver={version}', s, flags=re.M)
s = s.replace("REPLACE_WITH_LINUX_AMD64_SHA256", linux_amd64)
s = s.replace("REPLACE_WITH_LINUX_ARM64_SHA256", linux_arm64)
p.write_text(s)
print(f"已更新 Formula / Scoop / AUR 到 {version}")
PY
