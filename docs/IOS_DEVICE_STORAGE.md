# Physical iPhone Storage Baseline

How to run the secure-storage acceptance checks on a real iPhone, what has been recorded so far, and how a device differs from the simulator. Tracks [issue #3](https://github.com/Federis-AI/federis-edge-community/issues/3). All data is synthetic.

## Run it

You need a Mac with Xcode, an Apple development team, and an **unlocked** iPhone with Developer Mode on.

```bash
xcrun devicectl list devices   # find the device
bash scripts/verify_ios_physical_storage_host.sh <device-UDID> <team-ID> <bundle-ID-you-can-sign>
```

The script builds, signs and installs `NativeStorageHost`, launches it three times, and checks the results. It fails if any check is missing. For the simulator side and a comparison table:

```bash
bash scripts/verify_ios_native_storage_host.sh <available-simulator-UUID>
python3 scripts/verify_ios_storage_evidence.py --compare <simulator-summary.json> <physical-summary.json>
```

Each script prints the path of its `summary.json`, which holds the model, iOS version, Xcode version, source commit and check results. It leaves out the device UDID, team ID and bundle ID. Publish only `summary.json`; the build logs next to it do contain those identifiers.

## What is checked

| Issue #3 criterion | Check |
| :--- | :--- |
| Keychain enrollment and reopen | The key is enrolled, then the app is terminated and a new process reopens the stored audit and policy. The Keychain item must be after-first-unlock and this-device-only. |
| File protection | The directory, policy file and audit file must all report `NSFileProtectionCompleteUntilFirstUserAuthentication` (physical device only). |
| Backup exclusion | The directory must still carry the exclusion flag after relaunch. |
| Denial when the key is unavailable | With the key deleted, `open` fails, and `enroll` refuses to create a new key over existing ciphertext. |
| Signed-policy rollback | After relaunch, revision 1 is refused once revision 2 was activated, and revision 2 still opens. |
| Denied output | The blocked response throws instead of returning text, and the text is absent from the audit file on disk. |

## Recorded results

| Run | Device | Result |
| :--- | :--- | :--- |
| [PR #19](https://github.com/Federis-AI/federis-edge-community/pull/19), original fixture | iPhone 13 Pro Max (`iPhone14,3`), iOS 27.2.1 (`24B156`), Xcode 27.2 (`27B52`) | Reported by its author: 7 storage checks, audit-file protection, in-memory rollback and denied output passed |
| Current fixture, including relaunch checks | Physical iPhone | **Not run yet** |

PR #19 was revised after its device run, so that run does not cover persisted rollback or protection of the directory and policy file. No device run of those checks has been recorded.

## Simulator and device differences

Reported in PR #19. Replace this table with `--compare` output after the next device run.

| Area | Simulator | Physical iPhone |
| :--- | :--- | :--- |
| File protection attribute | Not reported | `NSFileProtectionCompleteUntilFirstUserAuthentication` |
| Hosting | SwiftPM XCTest runs directly | Needs a signed host app |
| Signing | Ad hoc, with `Simulator.entitlements` | Development team; default Keychain access group |

## Not covered

- Reading the store after a reboot but **before the first unlock**. The key-unavailable checks delete the key instead.
- Whether a real iCloud or Finder backup omits the directory. Only the exclusion flag is checked.
- Other iPhone models and iOS versions.
