package com.federis.edge.ai.checks

import com.federis.edge.*
import com.federis.edge.ai.*
import com.federis.edge.examples.*
import kotlinx.coroutines.delay

/** Synthetic checks for the permission-scoped host example (issue #11). No real files, network or user data. */
private class HostRig(val f: Fixture, grant: HostGrant = HostGrant("grant-1", setOf("read_note", "append_note"), setOf("notes/team/"), Long.MAX_VALUE),
                      val client: HostConnector = SyntheticNotesClient(mapOf("notes/team/plan" to "ship friday", "notes/private/salary" to "secret"))) {
    val asked = mutableListOf<HostApprovalRequest>()
    var approve: suspend (HostApprovalRequest) -> Boolean = { true }
    var active = true
    var now = 1_000L
    var logFails = false
    val log = mutableListOf<HostDecisionEntry>()
    val host = PermissionScopedHost(client, SyntheticNotesClient.capabilities, grant, HostCallApprover { asked += it; approve(it) },
        HostGrantStatus { active }, HostDecisionLog { if (logFails) error("log down"); log += it }) { now }
    fun hostDecisions() = log.map { it.decision.name }
    /** Scripted model turns counted from now, so several rigs can share one fixture. */
    fun turns(vararg outputs: String) { val base = f.modelCalls; f.output = { turn, _ -> outputs.getOrElse(turn - base - 1) { """{"final":"done"}""" } } }
}
private fun read(id: String, resource: String) = """{"id":"$id","tool":"read_note","arguments":{"resource":"$resource"}}"""
private fun append(id: String, resource: String, text: String) = """{"id":"$id","tool":"append_note","arguments":{"resource":"$resource","text":"$text"}}"""
private suspend fun refused(reason: AIReason, action: suspend () -> Unit) {
    try { action(); error("Expected $reason") } catch (e: AIException) { check(e.reason == reason) { "${e.reason} != $reason" } }
}

internal fun hostChecks(): List<Pair<String, suspend (Fixture, FederisEdge, EdgeAI) -> Unit>> = listOf(
    "host: approved read and write run once each with per-call approval and data-free audit" to { f, _, ai ->
        val r = HostRig(f); r.turns(read("c1", "notes/team/plan"), append("c2", "notes/team/plan", " ok"), """{"final":"Plan noted"}""")
        check(askWithHost(ai, r.host, f.audit, "update plan") == "Plan noted")
        check(r.asked.map { it.callId to it.effect } == listOf("c1" to HostEffect.READ, "c2" to HostEffect.WRITE) && r.asked.all { it.resource == "notes/team/plan" })
        val client = r.client as SyntheticNotesClient
        check(client.writes == listOf("notes/team/plan") && client.note("notes/team/plan") == "ship friday ok")
        check(f.inputs[1].contains("ship friday") && r.hostDecisions() == listOf("ALLOWED", "ALLOWED"))
        val tools = f.events.filter { it.stage.startsWith("tool") }
        check(tools.map { it.stage } == listOf("tool-preflight", "tool-terminal", "tool-preflight", "tool-terminal"))
        check(r.log.map { it.requestId } == tools.filter { it.stage == "tool-preflight" }.map { it.requestId } && r.log.all { it.policyRevision == 1L })
        check((f.events.map { it.toString() } + r.log.map { it.toString() }).none { e -> listOf("notes/", "ship", "friday", " ok").any { e.contains(it) } })
    },
    "host: ungranted capability is never declared to the model or executed" to { f, _, ai ->
        val r = HostRig(f, HostGrant("grant-1", setOf("read_note"), setOf("notes/team/"), Long.MAX_VALUE)); r.turns(append("c1", "notes/team/plan", "x"))
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, r.host, f.audit, "edit") }
        check(!f.inputs.first().contains("append_note") && r.asked.isEmpty() && (r.client as SyntheticNotesClient).writes.isEmpty())
    },
    "host: out-of-scope and traversal resources are denied before approval" to { f, _, ai ->
        for (resource in listOf("notes/private/salary", "notes/team/../private/salary", "notes/teamx", "notes/team/")) {
            val r = HostRig(f); f.output = { _, _ -> read("c1", resource) }
            refused(AIReason.TOOL_DENIED) { askWithHost(ai, r.host, f.audit, "read") }
            check(r.asked.isEmpty() && !f.inputs.any { it.contains("secret") } && r.hostDecisions() == listOf("SCOPE_DENIED"))
        }
        check(f.events.none { it.stage == "tool-preflight" })
    },
    "host: user refusal or approver failure prevents the action" to { f, _, ai ->
        val r = HostRig(f); r.turns(append("c1", "notes/team/plan", "x")); r.approve = { false }
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, r.host, f.audit, "edit") }
        val failing = HostRig(f); failing.turns(append("c1", "notes/team/plan", "x")); failing.approve = { error("dialog crashed") }
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, failing.host, f.audit, "edit") }
        check((r.client as SyntheticNotesClient).writes.isEmpty() && (failing.client as SyntheticNotesClient).writes.isEmpty())
        check(r.hostDecisions() == listOf("APPROVAL_DENIED") && failing.hostDecisions() == listOf("APPROVER_UNAVAILABLE"))
    },
    "host: expired or revoked grants deny, including revocation after approval" to { f, _, ai ->
        val expired = HostRig(f, HostGrant("grant-1", setOf("read_note"), setOf("notes/team/"), 500)); expired.turns(read("c1", "notes/team/plan"))
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, expired.host, f.audit, "read") }
        val revoked = HostRig(f); revoked.turns(read("c1", "notes/team/plan")); revoked.active = false
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, revoked.host, f.audit, "read") }
        check(expired.asked.isEmpty() && revoked.asked.isEmpty())
        val late = HostRig(f); late.turns(append("c1", "notes/team/plan", "x")); late.approve = { late.active = false; true }
        refused(AIReason.TOOL_FAILED) { askWithHost(ai, late.host, f.audit, "edit") }
        check((late.client as SyntheticNotesClient).writes.isEmpty() && f.events.last().let { it.stage == "tool-terminal" && it.reason == "FAILED" })
        check(expired.hostDecisions() == listOf("GRANT_EXPIRED") && revoked.hostDecisions() == listOf("GRANT_REVOKED") && late.hostDecisions() == listOf("ALLOWED"))
    },
    "host: grant budget holds even when the chat allows more calls, and is never refunded" to { f, _, ai ->
        val r = HostRig(f, HostGrant("grant-1", setOf("read_note"), setOf("notes/team/"), Long.MAX_VALUE, maxCalls = 1))
        r.turns(read("c1", "notes/team/plan"), read("c2", "notes/team/plan"))
        refused(AIReason.TOOL_DENIED) { ai.chat("read twice", r.host.tools(), r.host.authorizer, f.audit, ChatOptions(maxToolCalls = 4)) }
        check(r.asked.size == 1 && r.hostDecisions() == listOf("ALLOWED", "BUDGET_EXCEEDED"))
        val limited = HostRig(f, HostGrant("grant-2", setOf("read_note"), setOf("notes/team/"), Long.MAX_VALUE, maxCalls = 1)); limited.approve = { false }
        f.output = { turn, _ -> read("c$turn", "notes/team/plan") }
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, limited.host, f.audit, "read") }
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, limited.host, f.audit, "read") }
        check(limited.asked.size == 1)
    },
    "host: slow or oversized external host results fail once without retry or delivery" to { f, _, ai ->
        val slow = HostRig(f, HostGrant("grant-1", setOf("read_note"), setOf("notes/team/"), Long.MAX_VALUE, callTimeoutMs = 50),
            object : HostConnector { var calls = 0
                override suspend fun invoke(capability: String, resource: String, arguments: Map<String, ToolValue>): String { calls++; delay(5_000); return "late" } })
        slow.turns(read("c1", "notes/team/plan"))
        refused(AIReason.TOOL_FAILED) { askWithHost(ai, slow.host, f.audit, "read") }
        val big = HostRig(f, HostGrant("grant-1", setOf("read_note"), setOf("notes/team/"), Long.MAX_VALUE, maxResultBytes = 8)); big.turns(read("c1", "notes/team/plan"))
        refused(AIReason.TOOL_FAILED) { askWithHost(ai, big.host, f.audit, "read") }
        check(f.modelCalls == 2 && !f.inputs.any { it.contains("ship friday") } && f.events.count { it.stage == "tool-terminal" && it.reason == "FAILED" } == 2)
    },
    "host: decision audit failure fails closed before any action" to { f, _, ai ->
        val r = HostRig(f); r.turns(append("c1", "notes/team/plan", "x")); r.logFails = true
        refused(AIReason.TOOL_DENIED) { askWithHost(ai, r.host, f.audit, "edit") }
        check((r.client as SyntheticNotesClient).writes.isEmpty() && f.events.none { it.stage == "tool-preflight" })
    },
)
