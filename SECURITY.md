# Security Policy — Federis Edge 0.1.0

## Reporting a Vulnerability

If you discover a suspected vulnerability in `0.1.0`, please report it privately using either channel:

- **GitHub Private Vulnerability Reporting:** [Report a vulnerability](https://github.com/Federis-AI/federis-edge-community/security/advisories/new)
- **Email:** **contact@federis.in** with the subject `Federis Edge security report`

> **Synthetic data only:** Keep secrets, private signing keys, personal data, prompts, and production artifacts out of reports. Use minimal synthetic examples only.

## What to Include

- Affected version (for example `0.1.0`) and commit SHA or tag
- Target platform (`Android`, `iOS` / `macOS` / `Swift`, or verification scripts)
- Minimal synthetic reproduction steps
- Expected fail-closed behavior vs. actual observed behavior
- Security impact assessment (and optional suggested fix)

## Scope

This policy covers:
- **Android SDK (`packages/android/`):** `core`, `platform`, `assistant`, `catalog`, `rag`, `vector`, and `cloud`
- **Swift SDK (`Package.swift` / `packages/swift/`):** `FederisEdge` (`Sources/FederisEdge`)
- **Verification & governance tooling:** `tests/fixtures/`, `scripts/`, and source manifest checks
- **Examples & device harnesses:** `docs/examples/` and `tests/device/`

## Security Boundary & Shared Responsibility

- Host applications must independently protect credentials, model license rights, user consent flows, secure storage, and network policy.
- The SDK enforces fail-closed governance boundaries at runtime, but cannot sandbox a hostile host application or guarantee security on compromised devices.
- Do not perform unauthorized access or destructive testing against third-party systems or hosted endpoints.

## Coordinated Disclosure & Response

Response times are best effort. Please maintain confidentiality while maintainers triage, reproduce safely with synthetic inputs, assess affected versions, and coordinate an advisory and fix before public disclosure.
