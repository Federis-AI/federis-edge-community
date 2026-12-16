#!/bin/bash
# Local simulator only. No signing, publication, network model downloads or physical-device claims.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE="$ROOT/packages/swift"
if [[ $# != 1 ]]; then
    echo 'Usage: bash scripts/verify_ios_simulator.sh <available iOS simulator UUID>' >&2
    exit 2
fi
DESTINATION="$1"
xcodebuild -version
xcrun --sdk iphonesimulator --show-sdk-path
cmp "$ROOT/tests/fixtures/governance.tsv" "$PACKAGE/Tests/FederisEdgeSimulatorTests/Fixtures/governance.tsv"
cmp "$ROOT/tests/fixtures/signed-local-v1.tsv" "$PACKAGE/Tests/FederisEdgeSimulatorTests/Fixtures/signed-local-v1.tsv"
xcrun simctl list devices available -j | python3 -c 'import json,sys; data=json.load(sys.stdin); ids={d["udid"] for runtime,devices in data["devices"].items() if ".iOS-" in runtime for d in devices if d.get("isAvailable")}; sys.exit(0 if sys.argv[1] in ids else "Destination is not an available iOS simulator")' "$DESTINATION"
xcrun simctl bootstatus "$DESTINATION" -b
cd "$PACKAGE"
SCHEME="$(xcodebuild -list -json | python3 -c 'import json,sys; x=json.load(sys.stdin); schemes=x.get("workspace",x.get("project",{})).get("schemes",[]); print(next((s for s in ("FederisEdge-Package", "FederisEdge") if s in schemes), ""))')"
[[ -n "$SCHEME" ]] || { echo 'No Federis Edge package scheme found' >&2; exit 1; }
mkdir -p "$PACKAGE/.build"
RESULT="$(mktemp -d "$PACKAGE/.build/ios-simulator-XXXXXX")"
XCODEBUILD_ARGS=(-scheme "$SCHEME" -destination "platform=iOS Simulator,id=$DESTINATION" -only-testing:FederisEdgeSimulatorTests -parallel-testing-enabled NO -collect-test-diagnostics never -resultBundlePath "$RESULT/Tests.xcresult" CODE_SIGNING_ALLOWED=NO)
if [[ -n "${FEDERIS_IOS_DERIVED_DATA:-}" ]]; then
    mkdir -p "$FEDERIS_IOS_DERIVED_DATA"
    XCODEBUILD_ARGS+=(-derivedDataPath "$FEDERIS_IOS_DERIVED_DATA")
fi
xcodebuild test "${XCODEBUILD_ARGS[@]}" | tee "$RESULT/xcodebuild.log"
echo "Simulator evidence: $RESULT/Tests.xcresult"
