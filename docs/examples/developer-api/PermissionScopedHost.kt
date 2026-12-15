package com.federis.edge.examples

import com.federis.edge.*
import com.federis.edge.ai.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull

/*
 * Permission-scoped host integration example for issue #11. See docs/HOST_INTEGRATION.md.
 *
 * An external tool or desktop client is reached only through a replaceable HostConnector. The app issues a
 * HostGrant from its own authenticated state; the model can only *request* calls. Every call must pass, in order:
 * declared capability -> granted capability -> data scope -> grant expiry/revocation -> call budget ->
 * explicit per-call user approval -> durable host decision log. Execution then re-checks revocation, runs once under a deadline
 * and returns a bounded result, which EdgeAI treats as untrusted data for the next guarded model turn.
 * Nothing here adds SDK API, transport, network access or a dependency.
 */

/** Whether a capability only reads or can change data in the external host. */
enum class HostEffect { READ, WRITE }

/** One operation the external host exposes. Every capability addresses exactly one `resource` string. */
class HostCapability(val name: String, val description: String, val effect: HostEffect, arguments: Map<String, ValueType> = emptyMap()) {
    init { require("resource" !in arguments) }
    val schema = ObjectSchema(arguments + ("resource" to ValueType.STRING))
}

/** Replaceable transport to the external tool or desktop client (IPC, local socket, in-process...). Host code, not SDK code. */
interface HostConnector {
    suspend fun invoke(capability: String, resource: String, arguments: Map<String, ToolValue>): String
}

/**
 * Issued by the app from authenticated state, never from model output. `scopes` are resource prefixes ending in `/`
 * or exact resource IDs. Limits are per grant, so a long conversation cannot exceed them.
 */
class HostGrant(val grantId: String, capabilities: Set<String>, scopes: Set<String>, val expiresAtMillis: Long,
                val maxCalls: Int = 4, val callTimeoutMs: Long = 5_000, val maxResultBytes: Int = 4096) {
    val capabilities: Set<String> = capabilities.toSet()
    val scopes: Set<String> = scopes.toSet()
    init {
        require(grantId.isNotBlank() && this.capabilities.isNotEmpty() && this.scopes.isNotEmpty())
        require(this.scopes.all { it.trimEnd('/').let(::validResource) })
        require(maxCalls in 1..16 && callTimeoutMs in 1..60_000 && maxResultBytes in 1..65_536)
    }
    internal fun covers(resource: String) = validResource(resource) &&
        scopes.any { if (it.endsWith("/")) resource.startsWith(it) else resource == it }
}

/** What the user is shown and asked to approve. Contains no model-written free text besides the scoped resource ID. */
data class HostApprovalRequest(val grantId: String, val callId: String, val capability: String, val effect: HostEffect, val resource: String)

/** Explicit per-call user decision (for example a system dialog). Must not use model output as consent. */
fun interface HostCallApprover { suspend fun approve(request: HostApprovalRequest): Boolean }

/** Live revocation check against the app's own state (sign-out, permission change, user revoked access). */
fun interface HostGrantStatus { suspend fun active(grantId: String): Boolean }

/** Sanitized host decision codes. */
enum class HostDecision { ALLOWED, CAPABILITY_DENIED, SCOPE_DENIED, GRANT_EXPIRED, GRANT_REVOKED, BUDGET_EXCEEDED, APPROVAL_DENIED, APPROVER_UNAVAILABLE }

/**
 * One host decision, correlated with the SDK audit trail by request ID and policy revision. Holds no arguments,
 * resource IDs or results. The SDK's AuditStore accepts only SDK-defined stages, so host decisions are kept by the host.
 */
data class HostDecisionEntry(val requestId: java.util.UUID, val policyRevision: Long, val grantId: String, val callId: String,
                             val capability: String, val decision: HostDecision, val timestampMillis: Long)

/** Durable, host-owned decision log. A failure to record denies the action. */
fun interface HostDecisionLog { suspend fun record(entry: HostDecisionEntry) }

class PermissionScopedHost(private val connector: HostConnector, capabilities: List<HostCapability>, val grant: HostGrant,
                           private val approver: HostCallApprover, private val status: HostGrantStatus,
                           private val log: HostDecisionLog, private val clock: () -> Long = System::currentTimeMillis) {
    private val declared = capabilities.associateBy { it.name }
    private var used = 0
    private val approved = mutableSetOf<String>()
    init { require(declared.size == capabilities.size && grant.capabilities.all { it in declared }) }

    /** Only granted capabilities are ever declared to the model. */
    fun tools(): List<Tool> = grant.capabilities.sorted().map { name ->
        val capability = declared.getValue(name)
        Tool(name, capability.description, capability.schema, ToolHandler { call -> execute(call) })
    }

    val authorizer = ToolAuthorizer { call, approval ->
        val decision = decide(call)
        // Fail closed: an action is authorized only if its decision was durably audited.
        try { log.record(HostDecisionEntry(approval.requestId, approval.policyRevision, grant.grantId, call.id, call.name, decision, clock())) } catch (e: CancellationException) { throw e } catch (_: Exception) { return@ToolAuthorizer false }
        if (decision != HostDecision.ALLOWED) return@ToolAuthorizer false
        synchronized(this) { approved += call.id }
        true
    }

    /** Grant budget also caps the model's tool loop. */
    fun chatOptions(base: ChatOptions = ChatOptions()) = base.copy(maxToolCalls = minOf(base.maxToolCalls, grant.maxCalls),
        maxToolResultBytes = minOf(base.maxToolResultBytes, grant.maxResultBytes))

    private suspend fun decide(call: ToolCall): HostDecision {
        val capability = declared[call.name]
        if (capability == null || call.name !in grant.capabilities) return HostDecision.CAPABILITY_DENIED
        val resource = (call.arguments["resource"] as? ToolValue.Text)?.value ?: return HostDecision.SCOPE_DENIED
        if (!grant.covers(resource)) return HostDecision.SCOPE_DENIED
        if (clock() >= grant.expiresAtMillis) return HostDecision.GRANT_EXPIRED
        if (!activeGrant()) return HostDecision.GRANT_REVOKED
        synchronized(this) { if (used >= grant.maxCalls) return HostDecision.BUDGET_EXCEEDED; used++ } // Budget is spent once asked; never refunded.
        val request = HostApprovalRequest(grant.grantId, call.id, call.name, capability.effect, resource)
        val decision = try { approver.approve(request) } catch (e: CancellationException) { throw e } catch (_: Exception) { return HostDecision.APPROVER_UNAVAILABLE }
        return if (decision) HostDecision.ALLOWED else HostDecision.APPROVAL_DENIED
    }

    private suspend fun execute(call: ToolCall): String {
        // Only a call this host approved, once; revocation or expiry after approval still stops it.
        if (!synchronized(this) { approved.remove(call.id) }) throw HostCallRefused()
        if (clock() >= grant.expiresAtMillis || !activeGrant()) throw HostCallRefused()
        val resource = (call.arguments.getValue("resource") as ToolValue.Text).value
        val result = withTimeoutOrNull(grant.callTimeoutMs) { connector.invoke(call.name, resource, call.arguments - "resource") }
            ?: throw HostCallRefused() // Deadline: reported as a failed (never retried) action, not as caller cancellation.
        if (result.length > grant.maxResultBytes || result.toByteArray(Charsets.UTF_8).size > grant.maxResultBytes) throw HostCallRefused()
        return result
    }

    private suspend fun activeGrant() = try { status.active(grant.grantId) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
}

/** Sanitized refusal; EdgeAI reports it as TOOL_FAILED with a `tool-terminal FAILED` audit event. */
class HostCallRefused : Exception("HOST_CALL_REFUSED")

/** End-to-end use: the model sees only the granted, scoped tools; every call needs host checks and user approval. */
suspend fun askWithHost(ai: EdgeAI, host: PermissionScopedHost, audit: AuditStore, question: String): String =
    ai.chat(question, host.tools(), host.authorizer, audit, host.chatOptions()).text

/** Synthetic desktop notes client for tests and demos. In-memory only; no files, network or real user data. */
class SyntheticNotesClient(notes: Map<String, String>) : HostConnector {
    private val notes = notes.toMutableMap()
    val writes = mutableListOf<String>()
    override suspend fun invoke(capability: String, resource: String, arguments: Map<String, ToolValue>): String = when (capability) {
        "read_note" -> notes[resource] ?: "not found"
        "append_note" -> { val text = (arguments.getValue("text") as ToolValue.Text).value; require(text.length <= 200)
            notes[resource] = (notes[resource] ?: "") + text; writes += resource; "appended" }
        else -> error("unsupported")
    }
    fun note(resource: String) = notes[resource]
    companion object {
        val capabilities = listOf(
            HostCapability("read_note", "Read one note from the desktop notes client", HostEffect.READ),
            HostCapability("append_note", "Append short text to one note", HostEffect.WRITE, mapOf("text" to ValueType.STRING)))
    }
}

private val resourcePattern = Regex("[A-Za-z0-9_-]{1,64}(/[A-Za-z0-9_-]{1,64}){0,7}")
private fun validResource(resource: String) = resource.matches(resourcePattern)
