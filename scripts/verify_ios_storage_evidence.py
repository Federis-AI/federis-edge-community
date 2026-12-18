#!/usr/bin/env python3
"""Check NativeStorageHost storage results, write a shareable summary, and compare two summaries."""
import argparse
import copy
import json
import pathlib

PROTECTION = "NSFileProtectionCompleteUntilFirstUserAuthentication"
MAIN = ["fresh-key-absent", "keychain-enrollment", "same-key-reopen", "backup-exclusion-resource-value",
        "encrypted-audit-reopen", "missing-key-open-denied", "missing-key-over-ciphertext-denied"]
MAIN_DEVICE = ["persisted-policy-rollback-denied", "signed-policy-rollback-denied", "denied-output-withheld",
               "denial-audit-reopened"]
PREPARE = ["keychain-enrollment", "policy-revision-2-activated", "denied-output-withheld"]
VERIFY = ["new-process", "backup-exclusion-persisted", "keychain-device-only", "audit-reopened-after-relaunch",
          "policy-rollback-denied-after-relaunch", "current-policy-accepted-after-relaunch",
          "denied-output-withheld-after-relaunch", "missing-key-open-denied", "missing-key-over-ciphertext-denied"]


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def summarize(environment, run_id, main, prepare, verify, tool="", source=""):
    physical = environment == "physical"
    for name, result in (("main", main), ("prepare", prepare), ("verify", verify)):
        require(result["runID"].lower() == run_id.lower(), f"{name} result belongs to another run")
        require(result["status"].startswith("PASS:"), f"{name}: {result['status']}")
    for result in (prepare, verify):
        require(result["simulator"] is not physical, f"result did not come from a {environment} run")
    require(prepare["processID"] != verify["processID"], "relaunch did not start a new process")
    expected = {
        "main": (main["checks"], MAIN),
        "main device": (main["deviceChecks"], MAIN_DEVICE + ["file-protection-complete-until-first-auth"] * physical),
        "prepare": (prepare["checks"], PREPARE),
        "verify": (verify["checks"], VERIFY + ["file-protection-persisted"] * physical),
    }
    for name, (actual, wanted) in expected.items():
        require(sorted(actual) == sorted(wanted), f"{name} checks differ: {sorted(set(actual) ^ set(wanted))}")
    require(set(verify["fileProtection"]) == {"directory", "policy", "audit"}, "file protection was not observed")
    if physical:
        require(main["fileProtection"] == PROTECTION and set(verify["fileProtection"].values()) == {PROTECTION},
                "physical device did not report the required file protection")
    # Only these fields are shareable. Device identifiers, team and bundle IDs are never copied.
    return {
        "environment": environment, "deviceModel": verify["deviceModel"], "osVersion": verify["osVersion"],
        "tool": tool, "source": source,
        "checks": sorted(main["checks"] + main["deviceChecks"]),
        "relaunchChecks": sorted(prepare["checks"] + verify["checks"]),
        "fileProtection": verify["fileProtection"], "keychainAccessibility": verify["keychainAccessibility"],
        "backupExcluded": verify["backupExcluded"],
    }


def compare(simulator, physical):
    require(simulator["environment"] == "simulator" and physical["environment"] == "physical",
            "compare needs a simulator summary followed by a physical summary")
    rows = [(k, simulator[k], physical[k]) for k in ("deviceModel", "osVersion", "tool", "source")]
    rows += [(f"fileProtection.{k}", simulator["fileProtection"][k], physical["fileProtection"][k])
             for k in ("directory", "policy", "audit")]
    rows += [(k, simulator[k], physical[k]) for k in ("keychainAccessibility", "backupExcluded")]
    for group in ("checks", "relaunchChecks"):
        rows += [(name, "pass" if name in simulator[group] else "not run", "pass" if name in physical[group] else "not run")
                 for name in sorted(set(simulator[group]) ^ set(physical[group]))]
    lines = ["| Observation | Simulator | Physical iPhone | Differs |", "| :--- | :--- | :--- | :--- |"]
    lines += [f"| {name} | {a} | {b} | {'no' if a == b else 'yes'} |" for name, a, b in rows]
    return "\n".join(lines)


def self_test():
    def results(physical):
        main = {"runID": "A", "status": "PASS: 7", "checks": list(MAIN), "fileProtection": PROTECTION if physical else "none",
                "deviceChecks": MAIN_DEVICE + ["file-protection-complete-until-first-auth"] * physical}
        base = {"runID": "a", "status": "PASS: x", "simulator": not physical, "deviceModel": "iPhone0,0", "osVersion": "0"}
        prepare = {**base, "processID": 1, "checks": list(PREPARE)}
        verify = {**base, "processID": 2, "checks": VERIFY + ["file-protection-persisted"] * physical,
                  "fileProtection": dict.fromkeys(("directory", "policy", "audit"), PROTECTION if physical else "none"),
                  "keychainAccessibility": "after-first-unlock-this-device-only", "backupExcluded": True}
        return [main, prepare, verify]

    summaries = [summarize(env, "A", *results(env == "physical")) for env in ("simulator", "physical")]
    assert "| fileProtection.audit | none | " + PROTECTION + " | yes |" in compare(*summaries)
    breakages = [
        (0, "status", "FAIL: x"), (0, "fileProtection", "none"), (0, "checks", MAIN[1:]), (0, "deviceChecks", MAIN_DEVICE),
        (1, "runID", "B"), (1, "processID", 2), (1, "checks", []), (2, "simulator", True), (2, "checks", VERIFY),
        (2, "fileProtection", {"directory": PROTECTION, "policy": PROTECTION, "audit": "none"}), (2, "fileProtection", {}),
    ]
    for index, key, value in breakages:
        broken = copy.deepcopy(results(True))
        broken[index][key] = value
        try:
            summarize("physical", "A", *broken)
        except SystemExit:
            continue
        raise AssertionError(f"accepted broken {key}")
    print("PASS: storage evidence checker self-test")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--compare", nargs=2, metavar=("SIMULATOR", "PHYSICAL"), type=pathlib.Path)
    parser.add_argument("--environment", choices=("simulator", "physical"))
    parser.add_argument("--run-id")
    parser.add_argument("--results", type=pathlib.Path, help="directory holding result.json, prepare.json and verify.json")
    parser.add_argument("--tool", default="")
    parser.add_argument("--source", default="")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.compare:
        return print(compare(*(json.loads(p.read_text()) for p in args.compare)))
    if not (args.environment and args.run_id and args.results):
        parser.error("--environment, --run-id and --results are required")
    loaded = [json.loads((args.results / f"{name}.json").read_text()) for name in ("result", "prepare", "verify")]
    summary = summarize(args.environment, args.run_id, *loaded, args.tool, args.source)
    (args.results / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    print(f"PASS: {args.environment} storage evidence")


if __name__ == "__main__":
    main()
