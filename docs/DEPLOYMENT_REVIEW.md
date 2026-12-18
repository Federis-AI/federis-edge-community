# Deployment review on a physical-device rollout

Tracks [#10](https://github.com/Federis-AI/federis-edge-community/issues/10) · Android: `catalog/LocalDeploymentReview.kt`, `LocalDeploymentHandoff.kt` · iOS: `DeploymentReview.swift` · Example: [`RolloutHandoff.kt`](examples/deployment-api/RolloutHandoff.kt)

The deployment review tools compare a **baseline** (the currently approved model and policy) with a **candidate** using repeated evaluation runs on one physical device configuration. They are **review-only**: they never sign, activate, roll back or ship a policy or model. This guide shows how to run them on real devices and hand the result to a reviewer with the user's consent.

> **Status:** The rollout gates passed on a physical motorola edge 70 fusion (Android 16, llama.cpp) and iPhone 13 Pro Max (iOS 27.3, Core ML). Android also produced the consented handoff. The device evidence is host-reported.

## 1. What gets bound to each side

Every `LocalDeploymentDraft` (Android) and `ScopedDeploymentDraft` (iOS) is built only from runs that all match these exact identities. Otherwise the draft is refused (`INCOMPATIBLE_EVIDENCE`, or `policyDenied` on iOS).

| Identity | Bound by | Supplied as |
| --- | --- | --- |
| Model | Repository, 40-hex revision, filename, SHA-256 and declared licence of the reviewed artifact; route `modelId` must equal the artifact identity | `ModelArtifact` + `ArtifactReviewReference` |
| Policy | Revision and SHA-256 of the exact verified policy bytes the runs executed under; must be current when drafted | Signed policy loaded on the device |
| Runtime | `runtimeRevision` label plus route `providerId` | `EvaluationEnvironment.runtimeRevision` |
| Device | `deviceProfile` label (same for every run) | `EvaluationEnvironment.deviceProfile` |
| Suite | Suite ID, version, SHA-256 and exact case order | `LocalEvaluationSuite` |
| Runs | Unique run IDs; `minimumRuns`–32 runs, all passing | `LocalModelEvaluation.run` |

**Labels for physical devices.** Use a non-personal configuration label, never a serial number or account. For example:
- `deviceProfile = "pixel-8.android-15.ap4a-250105"` or `"iphone-15.ios-18-2.22c152"`
- `runtimeRevision = "litert-1-4-0.cpu"` or `"coreml-ios18.ane"`, including the backend actually used (see #5 for corroborating it)

Two drafts are only comparable when their device profile, route, purpose, classification and suite all match (`INCOMPATIBLE_SCOPE` otherwise).

**Handoff file (Android).** The comparison file now carries the **full identities of both sides**: `approvedBaseline` and `candidateEvidence`, each with model, runtime, policy, device, suite, run IDs and limits. It also carries `identityChanges`, a fixed-order list of what differs (`model`, `runtime`, `policy`, `device`), so a reviewer can tell exactly what is being proposed. The new fields are additive to `federis-edge-deployment-review-v1`; a 32-run file on each side stays under the 16 KiB limit.

## 2. Running a rollout review on a device

Use synthetic suites only. On each platform:

1. **Provision** the baseline model and runtime outside the SDK (no download is performed), and load the baseline signed policy.
2. **Run the suite** `minimumRuns` times (≥ 2) with `EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL` and the labels from §1, then build the baseline draft.
3. **Provision the candidate** model or runtime, and load the candidate signed policy with a **higher revision** that does not weaken restrictions.
4. Run the **same suite** the same number of times on the **same device profile**, then build the candidate draft.
5. **Compare** (`LocalDeploymentRegression.compare` / `ScopedDeploymentReview.compare`) and, with consent, hand off (§4).

Record the device, OS build, SDK commit, runtime and model identities, and the exact commands, as asked in #13.

## 3. Regression, stale evidence and recovery

| Situation | Android result | iOS result | Checked by |
| --- | --- | --- | --- |
| Candidate passes | `READY_FOR_OWNER_REVIEW` (draft proposed) | returns candidate | `rollout regression requires…` |
| Same or lower policy revision | `POLICY_REVISION_NOT_INCREASED` | throws `policyDenied` | same |
| Different device, route, purpose, classification or suite | `INCOMPATIBLE_SCOPE` | throws | same; handoff `identityChanges` lists `device` |
| Weaker limits, guards, assurance or network | `RESTRICTIONS_WEAKENED` | throws | same |
| Weaker acceptance (fewer runs, larger budget) | `ACCEPTANCE_WEAKENED` | throws | same |
| Slower beyond the allowed delta or budget | `LATENCY_REGRESSION` (held, no draft proposed) | throws | `rollout latency regression holds…` |
| **Stale:** candidate policy expired since its runs | `CANDIDATE_POLICY_NOT_CURRENT` | throws | `expired candidate cannot be proposed…` |
| **Stale:** policy updated on the device after runs | runs no longer bind; draft refused | refused | `deployment evaluation binds current verified bytes…` |
| **Stale:** synthetic or fixture evidence | `SYNTHETIC_EVIDENCE` | refused | deployment draft checks |
| **Recovery** after a held candidate | Re-issue the baseline model under a **new, higher** policy revision, collect **fresh** runs, and compare held → recovery | same | `rollout latency regression holds…` |

There is no "rollback" operation: re-approving the old baseline compares as `POLICY_REVISION_NOT_INCREASED`, so recovery always requires a new revision with fresh evidence.

**On iOS:** `compare` throws a single `policyDenied` for every rejection rather than a status, and there is no handoff export yet. Physical runs on iOS can confirm the binding and the gates, but not produce the reviewer file. Adding a Swift handoff is a possible follow-up.

## 4. Consented handoff

The review file holds **metadata only**: identities, limits, run IDs, worst latency and the result. It never holds prompts, outputs or personal data. It is still deployment information, so it leaves the device only with the user's explicit agreement.

[`RolloutHandoff.kt`](examples/deployment-api/RolloutHandoff.kt) shows a small host integration:

```kotlin
val outcome = handOffRolloutReview(baseline, candidate, maxAdditionalLatencyMillis = 500,
    consent = RolloutHandoffConsent { summary -> showReviewDialog(summary) },     // exact summary, explicit yes/no
    destination = RolloutHandoffDestination { file -> shareSheet(file) })        // host-chosen channel
```

- The user sees a `RolloutHandoffSummary`: result, device profile, both policy revisions, both model hashes, both runtimes and the run counts. If the result changes while the dialog is open, for example because the candidate expires, the host receives the updated status and skips delivery. The host can show a new consent prompt for that result.
- If the user says no, or the dialog fails, **no file is produced** and the destination is never called.
- Held results (for example `LATENCY_REGRESSION`) can still be handed off, so the reviewer can see *why* a candidate was held. They never include `candidateForOwnerReview`.
- `exportComparison(…, consent = false)` still fails with `POLICY_DENIED`.

## 5. Checks added

In `packages/android/checks/…/Checks.kt` (214 in total, all passing; full `verifySdk` also passes, including the public-API check):

1. **Identity binding:** the baseline and candidate sections each carry only their own model hash; the baseline section carries runtime, device and policy digest. `identityChanges` is correct for a model change (`model, policy`), a policy-only change (`policy`), a runtime change (`runtime, policy`) and a device change (`model, policy, device`, with `INCOMPATIBLE_SCOPE` and no proposed candidate). A 32-run file stays within 16 KiB.
2. **Consented handoff:** a refusal or a crashing dialog produces nothing. The summary shows the exact identities. An accepted held regression is delivered with its status and no proposed candidate. Exporting without consent is denied.

The Android regression suite also expires a candidate while consent is pending and verifies that the destination is never called. The Swift suite verifies the canonical artifact identity and rejects a different artifact with the same reported SHA-256 when the signed route names the original artifact.

## 6. Physical-device results

### Android: motorola edge 70 fusion (2026-12-14)

| | |
| --- | --- |
| Device | motorola edge 70 fusion, Snapdragon SM7635 (8 cores, arm64 with dot-product and i8mm), 11.7 GB RAM |
| OS | Android 16 (API 36), build `W2WE36.56-98-19` |
| Device profile label | `motorola-edge-70-fusion.android-16.w2we36-56-98-19` |
| SDK | branch `issue-10-deployment-review-evidence` (this PR), `core` + `catalog` compiled to DEX and run under ART via `app_process` |
| Runtime | llama.cpp `v1.1.1` CPU build, label `llama-cpp-v1.1.1.cpu-armv82-dotprod-i8mm.t<threads>` |
| Models | SmolLM2-1.7B-Instruct q4_k_m (`decd2598…`) and SmolLM2-360M-Instruct q8_0 (`48ab3034…`), Apache-2.0, pinned revisions; SHA-256 verified on the phone |
| Suite | `issue10-synthetic` v1: three one-word questions (France's capital, sky colour, 2 plus 2) and one input-guard denial |
| Power | Battery, 87%, not charging; policy floors 1 GiB free memory and 15% battery, read live from `/proc/meminfo` and the battery driver |
| Harness and raw evidence | [`tests/device/android-rollout/`](../tests/device/android-rollout/) · `results/2026-12-14-motorola-edge-70-fusion/` |

| Step (policy revision) | Setup | Result | Worst case | Notes |
| --- | --- | --- | --- | --- |
| Baseline (1) | 1.7B, 4 threads | `READY_FOR_OWNER_REVIEW` | 2,523 ms | 3/3 runs, all 4 cases passed; guard denial 34–49 ms with no model call |
| Candidate A: model downgrade (2) | 360M, 4 threads | `FAILED_EVIDENCE` | — | Answered "2" to "What is 2 plus 2?" in all 3 runs. A real quality regression, caught before review |
| Candidate B: runtime change (3) | 1.7B, 2 threads | `READY_FOR_OWNER_REVIEW` | 2,847 ms | All cases passed |
| Compare baseline → B, tolerance 0 | | `LATENCY_REGRESSION` | +324 ms | Held; no candidate proposed |
| Compare baseline → B, tolerance 30 s | | `READY_FOR_OWNER_REVIEW` | +324 ms | |
| Compare baseline → A | | `MISSING_REVIEW` | | A never formed a draft |
| Stale: policy update during runs (4 → 5) | 1.7B, 2 threads | `INCOMPATIBLE_EVIDENCE` | | Runs saw revisions 4 and 5; no draft |
| Stale: candidate expired (6, 75 s policy) | 1.7B, 2 threads | `CANDIDATE_POLICY_NOT_CURRENT` | | Drafted as `READY_FOR_OWNER_REVIEW` before expiry; refused after waiting 50.7 s for it to lapse |
| Recovery (7) | 1.7B, 4 threads | `READY_FOR_OWNER_REVIEW` over held B | 2,505 ms | Fresh runs; re-approving the old revision 1 gives `POLICY_REVISION_NOT_INCREASED` |
| Consented handoff (baseline vs B) | | Delivered, 3,180 bytes | | `identityChanges: ["runtime", "policy"]`; both sides carry device, runtime, model and 3 run IDs; status `LATENCY_REGRESSION`, no proposed candidate |

**Notes on this run:**
- **Latency covers the whole governed request:** signed-policy checks, guards, audit, plus starting llama.cpp and loading the model for each request, then 8 greedy tokens. It is not raw model throughput.
- The adapter takes the first word of the answer in lower case (for example "Blue." → `blue`) before the SDK's exact-text check. The expected answers were set to the correct answers before the run and were not tuned to either model.
- The phone's USB link dropped repeatedly during large transfers (adb "Protocol error"), so the files were copied in verified chunks and the run used wireless debugging. Nothing about the run depends on the transport.
- It's a command-line harness under ART, not a packaged app, and one device only. Thermal state was not recorded.

### iOS: iPhone 13 Pro Max

Physical device `iPhone14,3`, iOS 27.3 (`24C69`), Xcode 27.3 (`27C47`). The baseline, latency candidate and recovery ran on the same device and suite with three distinct run IDs per policy. The [device report](../tests/device/ios-rollout/results/iphone-13-pro-max-ios-27.3.json) records their signed policy SHA-256, runtime, exact model and device identities.

| Step | Policy revision | Result |
| --- | --- | --- |
| Baseline | 1 | Qualified. Worst governed completion time was 39 ms. |
| Quality regression | 2 | A model with different weights failed both output expectations in all three runs. The guard denial passed, and the candidate could not form a draft. |
| Latency regression | 3 | Held at zero additional latency tolerance. Qualified at the test's 30 s tolerance. Worst completion time was 237 ms. |
| Stale evidence and expiry | 4 | Reports from the previous policy were refused. Fresh reports qualified before expiry, then the same draft was refused after expiry. |
| Recovery | 5 | The old baseline revision was refused. Fresh baseline-model runs under revision 5 qualified at the test tolerance. Worst completion time was 54 ms. |

### Reproduce the iOS rollout

Use a connected, unlocked iPhone with Developer Mode and the existing development signing profile:

```bash
bash scripts/verify_ios_physical_storage_host.sh <device-UDID> <team-ID> <bundle-ID> --deployment-review
```

The test host compiles and runs two small synthetic convolution models using Core ML on the physical iPhone CPU. It verifies the model bytes before loading them and uses the exact artifact identity in each signed route. The suite checks two model outputs and one guard denial across three runs per policy. The slower configuration adds 150 ms per inference to exercise the latency gate deterministically; this is a rollout-control test rather than a benchmark of model or accelerator performance. The host keeps the raw evaluation prompts and outputs out of the report. The runner prints the local path to `deployment.json`, which includes model, device, policy and runtime identities and distinct run IDs for the baseline, held latency candidate and recovery.

The two runs cover the listed hardware and runtimes. The Swift SDK supplies review and comparison APIs. The consented handoff example and exported review artifact are Android-only.
