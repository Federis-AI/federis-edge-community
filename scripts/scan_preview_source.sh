#!/bin/bash
# Pinned official MIT-licensed Gitleaks executable is a local review/CI tool, not SDK content.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) arch=darwin_arm64; digest=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
  Linux-x86_64) arch=linux_x64; digest=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
  *) echo 'Unreviewed Gitleaks tool platform; fail closed' >&2; exit 2;;
esac
scratch=$(mktemp -d)
archive="$scratch/gitleaks.tar.gz"
trap 'rm -f "$archive" "$scratch/gitleaks"; rmdir "$scratch"' EXIT
if [[ -n "${FEDERIS_GITLEAKS_ARCHIVE:-}" ]]; then
  cp "$FEDERIS_GITLEAKS_ARCHIVE" "$archive"
else
  curl --fail --silent --show-error --location --retry 2 --connect-timeout 15 --max-time 90 --proto '=https' -o "$archive" "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_${arch}.tar.gz"
fi
printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 -c
tar -xzf "$archive" -C "$scratch" gitleaks
"$scratch/gitleaks" dir --config "$ROOT/.gitleaks.toml" --redact=100 --no-banner --exit-code 1 "$ROOT"
if [[ -e "$ROOT/.git" ]]; then
  "$scratch/gitleaks" git --log-opts='--all --full-history' --config "$ROOT/.gitleaks.toml" --redact=100 --no-banner --exit-code 1 "$ROOT"
fi
