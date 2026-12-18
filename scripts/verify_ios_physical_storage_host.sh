#!/bin/bash
# Runs the synthetic NativeStorageHost fixture on a connected, unlocked iPhone with Developer Mode on.
# Signs with your own development team. Device, team and bundle identifiers stay out of summary.json.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE="$ROOT/packages/swift"
[[ $# == 3 ]] || { echo 'Usage: bash scripts/verify_ios_physical_storage_host.sh <device UDID> <team ID> <bundle ID you can sign>' >&2; exit 2; }
DEST="$1" TEAM="$2" ID="$3"
[[ "$DEST" =~ ^[0-9A-Fa-f-]{24,40}$ ]] || { echo 'Invalid device UDID' >&2; exit 2; }
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo 'Invalid team ID' >&2; exit 2; }
[[ "$ID" =~ ^[A-Za-z0-9.-]+$ ]] || { echo 'Invalid bundle ID' >&2; exit 2; }
mkdir -p "$PACKAGE/.build"
OUT="$(mktemp -d "$PACKAGE/.build/physical-storage-host-XXXXXX")"
APP="$OUT/DerivedData/Build/Products/Debug-iphoneos/NativeStorageHost.app"
xcodebuild -project "$PACKAGE/Tests/NativeStorageHost/NativeStorageHost.xcodeproj" -scheme NativeStorageHost \
    -destination "platform=iOS,id=$DEST" -configuration Debug -derivedDataPath "$OUT/DerivedData" \
    DEVELOPMENT_TEAM="$TEAM" PRODUCT_BUNDLE_IDENTIFIER="$ID" CODE_SIGN_STYLE=Automatic CODE_SIGN_IDENTITY="Apple Development" \
    -allowProvisioningUpdates build > "$OUT/xcodebuild.log" 2>&1 || { tail -60 "$OUT/xcodebuild.log"; exit 1; }
codesign --verify --strict "$APP"
xcrun devicectl device install app --device "$DEST" "$APP" > "$OUT/install.log" 2>&1 || { cat "$OUT/install.log" >&2; exit 1; }
RUN="$(uuidgen)"
# Each launch terminates the previous process, so "verify" reopens what "prepare" stored.
launch_and_collect() {
    local remote="$1" local_copy="$OUT/$2"; shift 2
    xcrun devicectl device process launch --terminate-existing --device "$DEST" "$ID" --run-id "$RUN" "$@" \
        > "$OUT/launch.log" 2>&1 || { cat "$OUT/launch.log" >&2; echo 'Launch failed. Is the iPhone unlocked and the developer trusted?' >&2; return 1; }
    for ((i=0; i<90; i++)); do
        if xcrun devicectl device copy from --device "$DEST" --domain-type appDataContainer --domain-identifier "$ID" \
            --source "Documents/$remote" --destination "$local_copy" > "$OUT/copy.log" 2>&1 && [[ -s "$local_copy" ]]; then return 0; fi
        sleep 2
    done
    cat "$OUT/copy.log" >&2
    echo "No fresh native test result within timeout: $OUT" >&2
    return 1
}
launch_and_collect "result-$RUN.json" result.json
launch_and_collect "storage-prepare-$RUN.json" prepare.json --storage-phase prepare
launch_and_collect "storage-verify-$RUN.json" verify.json --storage-phase verify
python3 "$ROOT/scripts/verify_ios_storage_evidence.py" --environment physical --run-id "$RUN" --results "$OUT" \
    --tool "$(xcodebuild -version | paste -sd' ' -)" --source "$(git -C "$ROOT" describe --always --dirty --abbrev=12 --exclude '*')"
echo "Physical iPhone storage evidence: $OUT/summary.json"
