# Permission-scoped host integration

Tracks [#11](https://github.com/Federis-AI/federis-edge-community/issues/11). Example: [`docs/examples/developer-api/PermissionScopedHost.kt`](examples/developer-api/PermissionScopedHost.kt) · Checks: `packages/android/assistant-checks/…/HostChecks.kt`

This example shows how an app can let a governed model use an **external tool or desktop client** (here, a synthetic notes app) without giving the model the client's full power. It is built only on the existing `EdgeAI` tool API. It adds no SDK API, transport, network access or dependency, and either side can be replaced: the model runtime behind `FederisEdge`, or the external host behind `HostConnector`.

## 1. Contract

### Authorization

| Who decides | What |
| --- | --- |
| Signed policy (`FederisEdge`) | Whether the model may run at all for this purpose and classification. It is re-checked before every tool action by `EdgeAI`. |
| App (`HostGrant`) | Which capabilities, which data scope, until when, how many calls, per-call deadline and result size. It is issued from the app's own authenticated state, **never from model output**. |
| App (`HostGrantStatus`) | Whether the grant is still live (sign-out, permission change, user revoked access). It is checked before approval **and again just before execution**. |
| User (`HostCallApprover`) | An explicit yes/no for **every** call, shown the capability, its effect (`READ`/`WRITE`) and the exact resource. |
| Model | Can only *request* a call. Its arguments are untrusted, and it cannot supply consent or identity. |

The order is: declared and granted capability → data scope → expiry → revocation → call budget → user approval → durable decision log → (`EdgeAI`) policy re-evaluation and `tool-preflight` audit → revocation re-check → one execution.

Any failure stops the call. Thrown exceptions, approver errors and log failures all count as denial.

### Data scope

- The model is only told about **granted** capabilities. Anything else is undeclared and rejected as an unknown tool.
- Every capability addresses exactly one `resource`. It must match a strict pattern (no `.`, `..`, empty segments or trailing `/`) and fall under a granted scope, either an exact ID or a prefix ending in `/`.
- Scope is checked **before** the user is asked, so the user is never asked to approve something the grant doesn't cover.
- Results are capped at `maxResultBytes` and treated as untrusted data: they pass the policy's input guards before reaching the model again.

### Bounded execution

- One call at a time, each with a unique call ID, never retried (inherited from `EdgeAI`).
- `HostGrant.maxCalls` is a per-grant budget across conversations. Budget is spent once a call reaches the approval step, even if the user says no, and is never refunded. `chatOptions()` also lowers `EdgeAI`'s per-chat limit to it.
- Each external call runs under `callTimeoutMs`. A timeout counts as a failed action (`TOOL_FAILED`, audited `FAILED`), not as the caller cancelling.
- The handler runs only calls this host approved, once each.

### Audit

| Record | Owner | Content |
| --- | --- | --- |
| `preflight` / `terminal` per model turn | SDK `AuditStore` | Policy revision, provider, model, sanitized reason |
| `tool-preflight AUTHORIZED` / `tool-terminal COMPLETED·FAILED·CANCELLED` per action | SDK `AuditStore` (via `EdgeAI`) | Same metadata |
| `HostDecisionEntry` for every host decision, allowed or denied | Host `HostDecisionLog` | Request ID, policy revision, grant ID, call ID, capability, decision code, time |

None of these records holds arguments, resource IDs, note contents or results; a check asserts this. Host entries share the request ID and policy revision with the SDK's `tool-preflight` event, so the two trails can be joined.

**Why a separate host log?** The SDK's encrypted audit store deliberately accepts only SDK-defined stages and reasons, so a host-defined `host-authorization` stage is rejected. Keeping host decisions in a host-owned log avoids changing the audit format. If maintainers prefer one trail, adding a host-decision stage to `core` (and to the audit export verifier and the Swift side) is a follow-up for them to decide.

## 2. Synthetic example

`SyntheticNotesClient` is an in-memory stand-in for a desktop notes app with `read_note` (`READ`) and `append_note` (`WRITE`). It holds only synthetic data; there are no files, network calls or real user data.

```kotlin
val host = PermissionScopedHost(
    connector = SyntheticNotesClient(mapOf("notes/team/plan" to "ship friday")),
    capabilities = SyntheticNotesClient.capabilities,
    grant = HostGrant("grant-1", setOf("read_note", "append_note"), setOf("notes/team/"),
                      expiresAtMillis = now + 10 * 60_000, maxCalls = 4, callTimeoutMs = 5_000),
    approver = HostCallApprover { request -> showSystemDialog(request) },   // explicit, per call
    status = HostGrantStatus { grantId -> session.isSignedIn && grants.isActive(grantId) },
    log = HostDecisionLog { entry -> decisionStore.append(entry) },        // durable; failure denies
)
val answer = askWithHost(EdgeAI(edge, Request("", "notes", "internal")), host, audit, "Add 'ok' to the team plan")
```

### What the checks prove (8 checks, 33/33 assistant checks pass)

1. An approved read and write each run once with per-call approval. The SDK and host trails line up by request ID, and neither contains data.
2. An ungranted capability is never declared to the model or executed.
3. Out-of-scope, traversal-style (`notes/team/../private/salary`), look-alike-prefix and malformed resources are denied **before** the user is asked, and protected data never reaches the model.
4. A user refusal or a crashing approver prevents the action.
5. Expired and revoked grants are denied, including revocation **between approval and execution**.
6. The grant budget holds even when the chat allows more calls, and refusals still spend it.
7. Slow and oversized external results fail once, without retry or delivery to the model.
8. A failure to log a decision fails closed before any action.

Breaking the scope check, the pre-execution revocation check or the approval check each makes the suite fail.

## 3. Integration and dependency boundaries

| Layer | Provided by | Notes |
| --- | --- | --- |
| Signed policy, guards, model routing, SDK audit | Federis Edge (`core`, `assistant`) | Unchanged |
| Grant issuance, revocation, decision log storage | **App** | From authenticated app state; keep the log durable and user-scoped |
| Per-call approval UI | **App** | Use a system or app dialog. Never let the model render or answer it |
| `HostConnector` transport (IPC, local socket, App Intents, Android bound service…) | **App** | Replaceable. The SDK bundles no transport. Authenticate the peer process or app before trusting it |
| External tool or desktop client | Third party | Treat its output as untrusted data. Review its licence and terms separately |

**Not covered:** cross-device pairing, the peer process's own authentication, OS-level permissions of the external app, and rolling back side effects. `EdgeAI` never replays a call, but an action that failed or was cancelled may already have taken effect. iOS parity is not prototyped (no Swift toolchain was available), though the same contract maps onto the Swift `chat(prompt:tools:authorize:)` hook and `ScopedTool` in `LocalAssistant.swift`.
