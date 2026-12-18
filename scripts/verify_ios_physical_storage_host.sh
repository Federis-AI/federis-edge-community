#!/bin/bash
# Runs the synthetic NativeStorageHost fixture on a connected, unlocked iPhone with Developer Mode on.
# Signs with your own development team. Device, team and bundle identifiers stay out of summary.json.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE="$ROOT/packages/swift"
[[ $# == 3 || ( $# == 4 && "$4" == "--deployment-review" ) ]] || {
    echo 'Usage: bash scripts/verify_ios_physical_storage_host.sh <device UDID> <team ID> <bundle ID you can sign> [--deployment-review]' >&2
    exit 2
}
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
if [[ ${4:-} == --deployment-review ]]; then
    launch_and_collect "deployment-$RUN.json" deployment.json --deployment-review
    python3 - "$OUT/deployment.json" "$RUN" "$(xcodebuild -version | paste -sd' ' -)" <<'PYTHON'
import json
import sys
import uuid

with open(sys.argv[1]) as source:
    report = json.load(source)
if report.get("runID") != sys.argv[2] or "error" in report:
    raise SystemExit(report.get("error", "Stale deployment evidence"))
checks = {
    "baseline-qualified", "quality-regression-held", "latency-regression-held", "latency-tolerance-accepted",
    "stale-revision-rejected", "expired-candidate-rejected", "old-baseline-rejected", "fresh-recovery-qualified",
}
if set(report["checks"]) != checks:
    raise SystemExit("Incomplete deployment review")
baseline, candidate, recovery = (report[key] for key in ("baseline", "latencyCandidate", "recovery"))
for field in ("artifactSHA256", "deviceProfile", "suiteSHA256", "modelID"):
    if not baseline[field] == candidate[field] == recovery[field]:
        raise SystemExit(f"Deployment evidence does not bind a common {field}")
if not (baseline["runtimeRevision"] == recovery["runtimeRevision"] != candidate["runtimeRevision"]
        and baseline["policyRevision"] < candidate["policyRevision"] < recovery["policyRevision"]
        and candidate["worstMilliseconds"] > baseline["worstMilliseconds"]
        and len({run["policySHA256"] for run in (baseline, candidate, recovery)}) == 3
        and all(len(run["runIDs"]) == 3 for run in (baseline, candidate, recovery))
        and len({uuid.UUID(run_id) for run in (baseline, candidate, recovery) for run_id in run["runIDs"]}) == 9):
    raise SystemExit("Deployment evidence has incompatible runtime, policy or run identities")
report["tool"] = sys.argv[3]
with open(sys.argv[1], "w") as output:
    json.dump(report, output, indent=2, sort_keys=True)
    output.write("\n")
print("PASS: physical iPhone deployment review")
PYTHON
    echo "Physical iPhone deployment evidence: $OUT/deployment.json"
    exit 0
fi
launch_and_collect "result-$RUN.json" result.json
launch_and_collect "storage-prepare-$RUN.json" prepare.json --storage-phase prepare
launch_and_collect "storage-verify-$RUN.json" verify.json --storage-phase verify
python3 "$ROOT/scripts/verify_ios_storage_evidence.py" --environment physical --run-id "$RUN" --results "$OUT" \
    --tool "$(xcodebuild -version | paste -sd' ' -)" --source "$(git -C "$ROOT" describe --always --dirty --abbrev=12 --exclude '*')"
echo "Physical iPhone storage evidence: $OUT/summary.json"
