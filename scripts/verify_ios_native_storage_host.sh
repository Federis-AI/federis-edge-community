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
DATA="$(xcrun simctl get_app_container "$DEST" "$ID" data)"
# Each launch terminates the previous process, so "verify" reopens what "prepare" stored.
launch_and_collect() {
    local remote="$DATA/Documents/$1" local_copy="$OUT/$2"; shift 2
    xcrun simctl launch --terminate-running-process "$DEST" "$ID" --run-id "$RUN" "$@"
    for ((i=0; i<60; i++)); do
        if [[ -f "$remote" ]]; then cp "$remote" "$local_copy"; return 0; fi
        sleep 1
    done
    echo "No fresh native test result within timeout: $OUT" >&2
    return 1
}
launch_and_collect "result-$RUN.json" result.json
python3 - "$OUT/result.json" "$RUN" <<'PY'
import json
import sys

with open(sys.argv[1]) as evidence:
    result = json.load(evidence)
print(json.dumps(result, indent=2))
storage_checks = {
    "signed-policy-rollback-denied",
    "persisted-policy-rollback-denied",
    "denied-output-withheld",
    "denial-audit-reopened",
}
if (result.get("runID") != sys.argv[2] or not result.get("status", "").startswith("PASS:")
        or len(result.get("checks", [])) != 7 or not storage_checks <= set(result.get("deviceChecks", []))):
    raise SystemExit("Native host verification failed")

media = result.get("mediaEvalReport")
if (not isinstance(media, dict) or media.get("runID") != sys.argv[2]
        or media.get("indexedItems") != 11
        or media.get("topKRecall") != 1.0 or media.get("ocrWordAccuracy") != 1.0
        or media.get("recoveredVideoOffsetsMilliseconds") != [0, 1000]
        or any(media.get(check) is not True for check in ("revokedAccessDenied", "deletionVerified", "batchLimitEnforced"))):
    raise SystemExit("Mixed-media evaluation failed or its evidence is missing")

assistant = result.get("assistantReport")
assistant_checks = (
    "deniedToolBlocked",
    "boundedCancellation",
    "memoryConsentDenied",
    "memoryCiphertextVerified",
    "cloudRoutingBlocked",
)
if (not isinstance(assistant, dict) or assistant.get("runID") != sys.argv[2]
        or assistant.get("sequentialToolCalls") != 2
        or assistant.get("memoryCountBeforeClear") != 1 or assistant.get("memoryCountAfterClear") != 0
        or any(assistant.get(check) is not True for check in assistant_checks)):
    raise SystemExit("Assistant and opt-in memory checks failed or their evidence is missing")
PY
launch_and_collect "storage-prepare-$RUN.json" prepare.json --storage-phase prepare
launch_and_collect "storage-verify-$RUN.json" verify.json --storage-phase verify
python3 "$ROOT/scripts/verify_ios_storage_evidence.py" --self-test
python3 "$ROOT/scripts/verify_ios_storage_evidence.py" --environment simulator --run-id "$RUN" --results "$OUT" \
    --tool "$(xcodebuild -version | paste -sd' ' -)" --source "$(git -C "$ROOT" describe --always --dirty --abbrev=12 --exclude '*')"
echo "Native simulator storage evidence: $OUT/summary.json"
