# Contributing to Federis Edge

Thank you for contributing to **Federis Edge**, maintained by **AI Arsenal Private Limited**. Bug reports, device verification results, synthetic reproductions, documentation improvements, and code/test contributions are welcome.

> **Data hygiene:** Keep customer data, private prompts, credentials, signing keys, model weights, and proprietary code out of GitHub. Use the private channel in [SECURITY.md](SECURITY.md) for vulnerabilities.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Repository Layout](#repository-layout)
- [Building & Verifying Locally](#building--verifying-locally)
- [Contributor Agreement, DCO & Clearance Workflow](#contributor-agreement-dco--clearance-workflow)
- [Architecture & Engineering Standards](#architecture--engineering-standards)
- [Reporting Issues](#reporting-issues)

## Code of Conduct

By participating in this project, you agree to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting Started

1. **Pick or open a roadmap issue** and discuss your planned change with maintainers first.
2. **Fork the repository** and add `upstream`:
   ```bash
   git clone https://github.com/<your-username>/federis-edge-community.git
   cd federis-edge-community
   git remote add upstream https://github.com/Federis-AI/federis-edge-community.git
   ```
3. **Create a focused branch** from `main` (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`, or `test/<topic>`).
4. **Sign every commit (`git commit -s`)** using a DCO `Signed-off-by:` trailer matching the commit author email.

## Repository Layout

| Area | Path | What lives here |
| :--- | :--- | :--- |
| **Android SDK** | [`packages/android/`](packages/android/) | Seven runtime-independent Gradle modules (`core`, `platform`, `assistant`, `catalog`, `rag`, `vector`, `cloud`) plus internal check modules (`checks`, `assistant-checks`) |
| **Swift / Apple SDK** | [`Package.swift`](Package.swift), [`packages/swift/`](packages/swift/) | Swift 6 `FederisEdge` library, `EdgeExample`, `FederisEdgeTests`, and `NativeStorageHost` |
| **Shared Fixtures & Device Harness** | [`tests/fixtures/`](tests/fixtures/), [`tests/device/`](tests/device/) | Shared cross-platform governance fixtures (`governance.tsv`) and physical-device rollout harness |
| **Verification Scripts** | [`scripts/`](scripts/) | DCO verification, UTF-8/manifest verification, Gitleaks secret scan, OSV advisory check, API baseline check, and iOS simulator/host scripts |
| **Docs & Examples** | [`docs/`](docs/) | Integration guides, rollout/feasibility docs, SVG diagrams, and runnable Kotlin examples (`docs/examples/`) |

## Building & Verifying Locally

Run the relevant checks before opening or updating a pull request:

```bash
# Android SDK verification (builds & verifies all 7 runtime-independent modules)
(cd packages/android && ./gradlew -PfederisDeveloperPreview=true verifySdk --console=plain)

# Swift / macOS governance tests + release build
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift build -c release

# iOS simulator & native storage host (macOS with Xcode)
bash scripts/verify_ios_simulator.sh <available-simulator-UUID>
bash scripts/verify_ios_native_storage_host.sh <available-simulator-UUID>

# Repository source manifest, secret scan, and advisory checks
python3 scripts/verify_preview_source.py
bash scripts/scan_preview_source.sh
python3 scripts/check_preview_advisories.py
```

If you add, modify, or remove tracked files, refresh [`preview-source-manifest.json`](preview-source-manifest.json) before committing:

```bash
python3 scripts/verify_preview_source.py --refresh-manifest
python3 scripts/verify_preview_source.py
```

## Contributor Agreement, DCO & Clearance Workflow

External code, tests, and documentation are accepted under the [Federis Edge Contributor License Agreement](CONTRIBUTOR_AGREEMENT.md).

1. **Discuss and open a draft PR:** Discuss the proposed change in an issue, fork the repository, and open a draft pull request. Use `git commit -s` on every contributing commit. Disclose third-party material, co-authors, and employer or client rights before review.
2. **Sign the contributor agreement:** Sign [CONTRIBUTOR_AGREEMENT.md](CONTRIBUTOR_AGREEMENT.md) for the exact pull request revision and email it to **contact@federis.in**. If an organization owns the contribution, its authorized representative must sign. **Keep signatures, personal contact details, and identity evidence out of GitHub.**
3. **Maintainer clearance:** A maintainer verifies identity, authority, provenance, and coverage of every contributing commit, then stores the evidence privately. A separate protected pull request records the clearance in `.github/contributor-clearances.json`, keyed by the contribution PR number, GitHub author ID, exact reviewed head SHA, and an opaque evidence reference.
4. **Sync and merge requirements:** After the clearance record lands on `main`, merge `main` into the contribution branch. The CI gate accepts a clean base sync merge and checks the exact reviewed head; a rebase or any content change requires fresh clearance. CI checks and independent code-owner approval are required to merge.

If GitHub marks a same-repository submitter as a contributor without maintainer association, the same protected clearance record is required. DCO sign-off records provenance, while the agreement supplies the express grant AI Arsenal needs to offer both community and enterprise licenses. Verification covers any co-authored commits and third-party material (whose original terms continue to apply). Any change to CI workflows, clearance records, or verification scripts requires a separate maintainer PR. A maintainer removes a clearance through a protected PR if its basis changes.

<details>
<summary>Maintainer clearance ledger format &amp; clean base-sync rules</summary>

- **Ledger entry format (example only):** `{"42":{"author_id":"12345","head":"<full reviewed SHA>","record":"CLR-EXAMPLE"}}`
- **Clean base sync merge:** Merge the current protected base (`main`) as the second parent. `verify_dco.py` accepts an unsigned sync merge when Git reproduces its exact tree without conflicts. Every commit that introduces content still requires author `Signed-off-by:` sign-off. If merging has conflicts, clear the resolved revision before proceeding.

</details>

## Architecture & Engineering Standards

- **Keep governance fail-closed:** Add denial and audit tests alongside any new capability or route.
- **Preserve the runtime-independent adapter boundary:** Do not bundle native engine binaries, model weights, or unreviewed binary payloads in community SDK artifacts. Tracked files (aside from the Gradle wrapper JAR) must pass UTF-8 text checks in `scripts/verify_preview_source.py` (prefer SVG over PNG/JPEG for diagrams).
- **Maintain cross-platform parity:** Keep governance behavior consistent across Kotlin/Android and Swift using [`tests/fixtures/governance.tsv`](tests/fixtures/governance.tsv).
- **Discuss new dependencies first:** New external dependencies require licensing review, notice updates in `third-party/`, and passing OSV advisory checks (`scripts/check_preview_advisories.py`).
- **Keep PRs focused:** Use [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md), explain *what* changed and *why*, use only synthetic test fixtures, and update docs when public APIs change.

## Reporting Issues

- **Bug reports & feature requests:** Search existing issues first, then open an issue using the templates in [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/) with minimal synthetic reproduction steps, platform/OS details, and observed behavior.
- **Security vulnerabilities:** Report privately via [SECURITY.md](SECURITY.md) — never open a public issue.
