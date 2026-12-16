#!/bin/bash
# Independent simulator application with its own simulated Keychain access group. No device signing or publication.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE="$ROOT/packages/swift"
[[ $# == 1 ]] || { echo 'Usage: bash scripts/verify_ios_native_storage_host.sh <available iOS simulator UUID>' >&2; exit 2; }
DEST="$1"
xcrun simctl list devices available -j | python3 -c 'import json,sys; d=json.load(sys.stdin); ids={x["udid"] for rt,devices in d["devices"].items() if ".iOS-" in rt for x in devices if x.get("isAvailable")}; sys.exit(0 if sys.argv[1] in ids else "Not an available iOS simulator")' "$DEST"
mkdir -p "$PACKAGE/.build"
OUT="$(mktemp -d "$PACKAGE/.build/native-storage-host-XXXXXX")"
DERIVED_DATA="${FEDERIS_IOS_DERIVED_DATA:-$OUT/DerivedData}"
mkdir -p "$DERIVED_DATA"
APP="$DERIVED_DATA/Build/Products/Debug-iphonesimulator/NativeStorageHost.app"
xcodebuild -project "$PACKAGE/Tests/NativeStorageHost/NativeStorageHost.xcodeproj" -scheme NativeStorageHost -destination "platform=iOS Simulator,id=$DEST" -configuration Debug -derivedDataPath "$DERIVED_DATA" CODE_SIGNING_ALLOWED=YES CODE_SIGN_IDENTITY=- build > "$OUT/xcodebuild.log" 2>&1 || { tail -60 "$OUT/xcodebuild.log"; exit 1; }
codesign --verify --strict "$APP"
python3 - "$APP" "$PACKAGE/Sources/FederisEdge/PrivacyInfo.xcprivacy" <<'PY'
import pathlib, plistlib, sys
app, source = map(pathlib.Path, sys.argv[1:])
expected = plistlib.loads(source.read_bytes())
matches = [p for p in app.rglob("PrivacyInfo.xcprivacy") if plistlib.loads(p.read_bytes()) == expected]
assert len(matches) == 1, "Expected one exact SDK privacy manifest in host app bundle"
assert expected == {"NSPrivacyTracking":False,"NSPrivacyTrackingDomains":[],"NSPrivacyCollectedDataTypes":[],"NSPrivacyAccessedAPITypes":[{"NSPrivacyAccessedAPIType":"NSPrivacyAccessedAPICategoryFileTimestamp","NSPrivacyAccessedAPITypeReasons":["C617.1"]}]}
print("PASS: exact SDK privacy manifest packaged in simulator app")
PY
xcrun simctl bootstatus "$DEST" -b
xcrun simctl install "$DEST" "$APP"
ID=com.federis.edge.simulator.storagefixture
RUN="$(uuidgen)"
xcrun simctl launch --terminate-running-process "$DEST" "$ID" --run-id "$RUN"
DATA="$(xcrun simctl get_app_container "$DEST" "$ID" data)"
RESULT="$DATA/Documents/result-$RUN.json"
for ((i=0; i<60; i++)); do
    if [[ -f "$RESULT" ]]; then
        cp "$RESULT" "$OUT/result.json"
        python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(json.dumps(r,indent=2)); sys.exit(0 if r["runID"]==sys.argv[2] and r["status"].startswith("PASS:") and len(r["checks"])==7 and {"signed-policy-rollback-denied","persisted-policy-rollback-denied","denied-output-withheld","denial-audit-reopened"} <= set(r["deviceChecks"]) else 1)' "$OUT/result.json" "$RUN"
        echo "Native simulator storage evidence: $OUT/result.json"
        exit 0
    fi
    sleep 1
done
echo "No fresh native test result within timeout: $OUT" >&2
exit 1
