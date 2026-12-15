#!/usr/bin/env bash
# Push a large file to the phone in 32 MB pieces with retries, then reassemble and verify its SHA-256 on-device.
set -u
src="$1"; expected="$2"; dest_dir=/data/local/tmp/federis-rollout; name=$(basename "$src")
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
split -b 32M -d -a 3 "$src" "$work/$name.part."
adb shell "mkdir -p $dest_dir/parts && rm -f $dest_dir/parts/$name.part.*"
for part in "$work"/$name.part.*; do
  size=$(stat -c %s "$part"); ok=0
  for attempt in 1 2 3 4 5 6; do
    adb wait-for-device
    if adb push "$part" "$dest_dir/parts/" >/dev/null 2>&1 && \
       [ "$(adb shell stat -c %s "$dest_dir/parts/$(basename "$part")" 2>/dev/null | tr -d '\r')" = "$size" ]; then ok=1; break; fi
    echo "retry $(basename "$part") attempt $attempt"
  done
  [ $ok = 1 ] || { echo "FAILED $(basename "$part")"; exit 1; }
done
adb wait-for-device
adb shell "cd $dest_dir && cat parts/$name.part.* > $name && rm -f parts/$name.part.*"
actual=$(adb shell sha256sum "$dest_dir/$name" | awk '{print $1}' | tr -d '\r')
[ "$actual" = "$expected" ] && echo "VERIFIED $name $actual" || { echo "HASH MISMATCH $name $actual"; exit 1; }
