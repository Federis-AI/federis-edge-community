package com.federis.edge

import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

class FederisEdge private constructor(
    config: EdgeConfig,
    private val verifier: SignedPolicyVerifier,
    initial: VerifiedPolicy,
    providers: Map<String, ModelProvider>,
    guards: Map<String, Guardrail>,
    private val contexts: ContextResolver,
    private val resources: ResourceProbe,
    private val audit: AuditStore,
    private val clock: EdgeClock
) {
    private val config = config.copy(allowedRoutes = config.allowedRoutes.toSet(), allowedPurposes = config.allowedPurposes.toSet(), allowedClassifications = config.allowedClassifications.toSet())
    private val initialProviders = providers.toMap()
    private var providers = initialProviders
    private val initialGuards = guards.toMap()
    private var guards = initialGuards
    private val state = Mutex()
    private var current = initial
    private var closed = false
    private val closeCompletion = CompletableDeferred<Unit>()
    private val active = mutableMapOf<UUID, CompletableJob>()
    private data class Snapshot(val verified: VerifiedPolicy, val limits: Limits, val guards: Map<String, Guardrail>, val providers: Map<String, ModelProvider>)

    companion object {
        suspend fun initialize(
            config: EdgeConfig, bundle: SignedPolicyBundle, verifier: SignedPolicyVerifier,
            providers: Map<String, ModelProvider>, guards: Map<String, Guardrail>,
            contexts: ContextResolver, resources: ResourceProbe, audit: AuditStore,
            clock: EdgeClock = SystemEdgeClock
        ): FederisEdge = withContext(Dispatchers.IO) {
            val verified = verifier.verify(bundle)
            val edge = FederisEdge(config, verifier, verified, providers, guards, contexts, resources, audit, clock)
            edge.validateConfiguration(verified.policy)
            verifier.activate(verified)
            edge
        }
    }
    private fun validateConfiguration(policy: Policy, update: Boolean = false, guards: Map<String, Guardrail> = this.guards, providers: Map<String, ModelProvider> = this.providers) {
        config.limits.validate()
        if (config.allowedRoutes.isEmpty() || config.defaultRoute !in config.allowedRoutes || config.allowedPurposes.isEmpty() || config.allowedClassifications.isEmpty()) deny(Reason.CONFIG_INVALID)
        if (!update && (!policy.routes.map { it.id }.containsAll(config.allowedRoutes) || !policy.purposes.containsAll(config.allowedPurposes) || !policy.classifications.containsAll(config.allowedClassifications))) deny(Reason.CONFIG_INVALID)
        if (providers.isEmpty() || providers.keys.any { !validId(it) } || providers.any { it.key != it.value.descriptor.id } || guards.any { !validId(it.key) || it.key != it.value.id }) deny(Reason.CONFIG_INVALID)
        for (id in policy.inputGuards + policy.outputGuards) if (guards[id] == null) deny(Reason.CONFIG_INVALID)
        for (route in policy.routes.filter { it.id in config.allowedRoutes }) {
            val descriptor = providers[route.providerId]?.descriptor ?: deny(Reason.CONFIG_INVALID)
            if (descriptor.modelId != route.modelId || descriptor.kind != route.kind || descriptor.endpoint != route.endpoint) deny(Reason.CONFIG_INVALID)
            if (config.offline && route.kind != ProviderKind.LOCAL) deny(Reason.CONFIG_INVALID)
        }
    }
    private fun snapshot() = Snapshot(current, current.policy.limits.narrow(config.limits), guards, providers)
    private suspend fun check(snapshot: Snapshot) {
        currentCoroutineContext().ensureActive()
        withContext(Dispatchers.IO) { verifier.checkCurrent(snapshot.verified) }
        currentCoroutineContext().ensureActive()
    }
    private suspend fun preflight(request: Request, snapshot: Snapshot): Pair<Route, String> {
        check(snapshot)
        val policy = snapshot.verified.policy
        val route = policy.routes.find { it.id == (request.routeId ?: config.defaultRoute) } ?: deny(Reason.POLICY_DENIED)
        if (route.kind == ProviderKind.CLOUD && (config.offline || !policy.allowNetwork || !request.authorizeCloud)) deny(Reason.NETWORK_FORBIDDEN)
        if (route.id !in config.allowedRoutes || request.purpose !in config.allowedPurposes || request.purpose !in policy.purposes ||
            request.classification !in config.allowedClassifications || request.classification !in policy.classifications) deny(Reason.POLICY_DENIED)
        checkedUtf8Size(request.prompt, snapshot.limits.maxInputBytes)
        val context = try { contexts.resolve(request) } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.IDENTITY_UNTRUSTED) }
        val claims = context.copy(allowedPurposes = context.allowedPurposes.toSet(), allowedClassifications = context.allowedClassifications.toSet())
        if (claims.assurance.ordinal < policy.minimumAssurance.ordinal || request.purpose !in claims.allowedPurposes || request.classification !in claims.allowedClassifications) deny(Reason.IDENTITY_UNTRUSTED)
        checkResources(snapshot, route)
        val text = inspect(request.prompt, policy.inputGuards, claims, snapshot.limits.maxInputBytes, snapshot)
        check(snapshot)
        return route to text
    }
    private suspend fun checkResources(snapshot: Snapshot, route: Route) = withContext(Dispatchers.IO) {
        try {
            val available = resources.current()
            if (available.availableMemoryBytes < 0 || available.availableMemoryBytes < snapshot.limits.minAvailableMemoryBytes ||
                available.batteryPercent !in 0..100 || available.batteryPercent < snapshot.limits.minBatteryPercent) deny(Reason.RESOURCE_LIMIT)
            if (resources is RuntimeResourceProbe) {
                if (resources.samplingIntervalMs !in 100..5000) deny(Reason.CONFIG_INVALID)
                resources.checkRuntimeResources(route, snapshot.limits)
            }
        } catch (e: CancellationException) { throw e }
        catch (e: EdgeException) { throw e }
        catch (_: Exception) { deny(Reason.RESOURCE_LIMIT) }
    }
    private suspend fun executeMonitored(snapshot: Snapshot, route: Route, action: suspend () -> ProviderReceipt): ProviderReceipt = coroutineScope {
        checkResources(snapshot, route)
        val interval = (resources as? RuntimeResourceProbe)?.samplingIntervalMs ?: 500L
        val monitor = launch(Dispatchers.IO) {
            try { while (isActive) { delay(interval); checkResources(snapshot, route) } }
            catch (failure: CancellationException) {
                // A probe's own timeout/cancellation must not silently disable live protection.
                currentCoroutineContext().ensureActive()
                deny(Reason.RESOURCE_LIMIT)
            }
        }
        try {
            val receipt = action()
            checkResources(snapshot, route)
            receipt
        } finally { withContext(NonCancellable) { monitor.cancelAndJoin() } }
    }
    private suspend fun inspect(initial: String, ids: List<String>, context: TrustedContext, bound: Int, snapshot: Snapshot): String {
        var text = initial
        var transformations = 0
        while (true) {
            checkedUtf8Size(text, bound)
            var changed = false
            for (id in ids) {
                check(snapshot)
                val guard = snapshot.guards[id] ?: deny(Reason.GUARD_UNAVAILABLE)
                val decision = try { guard.inspect(text, context) } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.GUARD_UNAVAILABLE) }
                when (decision) {
                    GuardDecision.Permit -> Unit
                    GuardDecision.Block -> deny(Reason.GUARD_BLOCKED)
                    is GuardDecision.Transform -> {
                        if (decision.text != text) {
                            if (++transformations > 4) deny(Reason.GUARD_BLOCKED)
                            text = decision.text; changed = true; break
                        }
                    }
                }
            }
            if (!changed) return text
            // Restart ALL mandatory guards after a transformation. Metadata policy is immutable.
        }
    }
    /** Advisory only; generate independently repeats every check and requires durable audit. */
    suspend fun evaluate(request: Request): Evaluation {
        val id = UUID.randomUUID()
        val ownJob = Job(currentCoroutineContext()[Job])
        var revision: Long? = null
        try {
            val snapshot = state.withLock {
                if (closed) deny(Reason.CLOSED)
                val snapshot = snapshot()
                revision = snapshot.verified.policy.revision
                if (active.size >= snapshot.limits.maxConcurrentRequests) deny(Reason.RESOURCE_LIMIT)
                active[id] = ownJob
                snapshot
            }
            withContext(ownJob + Dispatchers.Default) { withTimeout(snapshot.limits.timeoutMs) { preflight(request, snapshot) } }
            return state.withLock {
                ownJob.ensureActive(); currentCoroutineContext().ensureActive()
                if (closed) deny(Reason.CLOSED)
                Evaluation(true, null, revision)
            }
        } catch (e: Exception) {
            val failure = if (state.withLock { closed }) Reason.CLOSED else reason(e)
            return Evaluation(false, failure, revision)
        } finally {
            withContext(NonCancellable) { state.withLock { active.remove(id) } }
            ownJob.complete()
        }
    }
    suspend fun generate(request: Request): Completion = generate(request, OutputDecoder { it })

    /** Decode structured provider output before mandatory final inspection and terminal audit. */
    suspend fun generate(request: Request, decoder: OutputDecoder): Completion {
        val id = UUID.randomUUID()
        val started = clock.monotonicNanos()
        val ownJob = Job(currentCoroutineContext()[Job])
        val snapshot: Snapshot
        var admission: Reason? = null
        state.withLock {
            snapshot = snapshot()
            admission = if (closed) Reason.CLOSED else if (active.size >= snapshot.limits.maxConcurrentRequests) Reason.RESOURCE_LIMIT else null
            if (admission == null) active[id] = ownJob
        }
        var route = snapshot.verified.policy.routes.find { it.id == config.defaultRoute } ?: snapshot.verified.policy.routes.first()
        try {
            admission?.let { deny(it) }
            val text = withContext(ownJob + Dispatchers.Default) {
                withTimeout(snapshot.limits.timeoutMs) {
                    val preflight = preflight(request, snapshot)
                    route = preflight.first
                    record(id, snapshot, route, "preflight", "ALLOWED", started)
                    check(snapshot)
                    val output = BoundedOutput(snapshot.limits.maxOutputBytes)
                    val provider = snapshot.providers[route.providerId] ?: deny(Reason.PROVIDER_UNAVAILABLE)
                    val rawOutput = try {
                        val receipt = try { executeMonitored(snapshot, route) { provider.execute(AuthorizedInvocation(preflight.second, route, snapshot.limits, id), output) } }
                            catch (e: EdgeException) { throw e }
                            catch (e: CancellationException) { throw e }
                            catch (_: Exception) { deny(Reason.PROVIDER_UNAVAILABLE) }
                        check(snapshot)
                        if (receipt.providerId != route.providerId || receipt.modelId != route.modelId) deny(Reason.POLICY_DENIED)
                        if (receipt.outputTokens !in 0..snapshot.limits.maxOutputTokens) deny(Reason.RESOURCE_LIMIT)
                        output.finish()
                    } finally { output.discard() }
                    // Resolve context again to catch revoked assertions before output delivery.
                    val context = try { contexts.resolve(request) } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.IDENTITY_UNTRUSTED) }
                    if (context.assurance.ordinal < snapshot.verified.policy.minimumAssurance.ordinal || request.purpose !in context.allowedPurposes || request.classification !in context.allowedClassifications) deny(Reason.IDENTITY_UNTRUSTED)
                    val inspected = inspect(rawOutput, snapshot.verified.policy.outputGuards, context, snapshot.limits.maxOutputBytes, snapshot)
                    val decoded = try { decoder.decode(inspected) }
                        catch (e: EdgeException) { throw e }
                        catch (e: CancellationException) { throw e }
                        catch (_: Exception) { deny(Reason.PROVIDER_UNAVAILABLE) }
                    checkedUtf8Size(decoded, snapshot.limits.maxOutputBytes)
                    val checked = if (decoded == inspected) inspected else inspect(decoded, snapshot.verified.policy.outputGuards, context, snapshot.limits.maxOutputBytes, snapshot)
                    check(snapshot)
                    checkResources(snapshot, route)
                    record(id, snapshot, route, "terminal", "ALLOWED", started)
                    check(snapshot)
                    checked
                }
            }
            return state.withLock {
                ownJob.ensureActive(); currentCoroutineContext().ensureActive()
                if (closed) deny(Reason.CLOSED)
                Completion.Approved(id, text, snapshot.verified.policy.revision, route.providerId, route.modelId)
            }
        } catch (e: Exception) {
            var code = reason(e)
            if (state.withLock { closed }) code = Reason.CLOSED
            if (code != Reason.CLOSED) {
                try {
                    withContext(NonCancellable + Dispatchers.IO) { withTimeout(1000) { record(id, snapshot, route, "terminal", code.name, started) } }
                } catch (_: Exception) { code = Reason.AUDIT_UNAVAILABLE }
            }
            return Completion.Denied(id, code)
        } finally {
            withContext(NonCancellable) { state.withLock { active.remove(id) } }
            ownJob.complete()
        }
    }
    private suspend fun record(id: UUID, snapshot: Snapshot, route: Route, stage: String, reason: String, started: Long) {
        val event = AuditEvent(id, snapshot.verified.policy.revision, route.providerId, route.modelId, stage, reason, clock.wallMillis(), maxOf(0, (clock.monotonicNanos() - started) / 1_000_000))
        try { audit.append(event) } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
    }
    /** Validate completely, commit rollback state, then atomically replace and revoke in-flight work. */
    suspend fun updatePolicy(bundle: SignedPolicyBundle) = updatePolicy(bundle, emptyList())

    /** Activate signed policy and immutable authored rules atomically. Existing host guards cannot be replaced. */
    suspend fun updatePolicy(bundle: SignedPolicyBundle, definitions: List<GuardrailDefinition>) = updatePolicy(bundle, definitions, emptyList())

    /** A new host provider requires a matching signed route and existing configured route authorization. */
    suspend fun updatePolicy(bundle: SignedPolicyBundle, definitions: List<GuardrailDefinition>, newProviders: List<ModelProvider>) {
        if (newProviders.size > 32 || newProviders.map { it.descriptor.id }.distinct().size != newProviders.size) deny(Reason.CONFIG_INVALID)
        val suppliedProviders = newProviders.toList()
        if (definitions.size > 64 || definitions.map { it.id }.distinct().size != definitions.size) deny(Reason.CONFIG_INVALID)
        val supplied = definitions.toList()
        val verified = withContext(Dispatchers.IO) { verifier.verify(bundle) }
        state.withLock {
            if (closed) deny(Reason.CLOSED)
            val referenced = (verified.policy.inputGuards + verified.policy.outputGuards).toSet()
            if (supplied.any { it.id !in referenced }) deny(Reason.CONFIG_INVALID)
            val candidate = initialGuards + guards.filterKeys { it in referenced }
            val additions = supplied.associate { definition ->
                val existing = candidate[definition.id]
                if (existing != null && (existing !is AuthoredGuardrail || !existing.definition.encoded().contentEquals(definition.encoded()))) deny(Reason.CONFIG_INVALID)
                definition.id to definition.createGuard()
            }
            val nextGuards = candidate + additions
            val providerIds = verified.policy.routes.map { it.providerId }.toSet()
            val providerCandidate = initialProviders + providers.filterKeys { it in providerIds }
            val new = suppliedProviders.associate { provider ->
                val descriptor = provider.descriptor
                if (providerCandidate[descriptor.id]?.let { it !== provider } == true ||
                    verified.policy.routes.none { it.providerId == descriptor.id && it.modelId == descriptor.modelId && it.kind == descriptor.kind && it.endpoint == descriptor.endpoint }) deny(Reason.CONFIG_INVALID)
                descriptor.id to provider
            }
            val nextProviders = providerCandidate + new
            validateConfiguration(verified.policy, update = true, guards = nextGuards, providers = nextProviders)
            currentCoroutineContext().ensureActive()
            withContext(NonCancellable + Dispatchers.IO) {
                verifier.activate(verified)
                current = verified
                guards = nextGuards
                providers = nextProviders
                active.values.forEach { it.cancel(CancellationException("Policy updated")) }
            }
        }
    }
    /** Snapshot an exact local feature's current verified policy for advisory evidence binding. */
    suspend fun localPolicyEvidence(feature: LocalFeature): LocalPolicyEvidence = state.withLock {
        if (closed) deny(Reason.CLOSED)
        if (config != feature.configuration() || current.policy.allowNetwork || current.policy.routes != listOf(feature.route) ||
            current.policy.purposes != setOf(feature.purpose) || current.policy.classifications != setOf(feature.classification) ||
            current.policy.limits != feature.limits) deny(Reason.CONFIG_INVALID)
        withContext(Dispatchers.IO) { verifier.checkCurrent(current) }
        LocalPolicyEvidence(current.policy.revision, current.digest.joinToString("") { "%02x".format(it.toInt() and 255) })
    }
    suspend fun exportAudit(consent: Boolean): List<AuditEvent> {
        state.withLock { if (closed) deny(Reason.CLOSED) }
        return try { audit.export(consent) } catch (e: EdgeException) { throw e } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
    }
    /** Explicitly consented, signed bounded snapshot; the verifier supplies a fresh challenge and enrolled public key. */
    suspend fun exportSignedAudit(consent: Boolean, scopeId: String, challenge: ByteArray,
                                  pinnedKey: java.security.PublicKey, signer: AuditExportSigner): ByteArray {
        if (!consent) deny(Reason.POLICY_DENIED)
        if (challenge.size != 32) deny(Reason.AUDIT_UNAVAILABLE)
        val binding = challenge.copyOf()
        return withContext(Dispatchers.IO) {
            try {
                AuditSnapshotCodec.checkBinding(scopeId, binding, pinnedKey)
                val events = exportAudit(true)
                if (events.size > AuditSnapshotCodec.MAX_EVENTS) deny(Reason.AUDIT_UNAVAILABLE)
                val signed = AuditSnapshotCodec.sign(scopeId, binding, clock.wallMillis(), events.toList(), pinnedKey, signer)
                state.withLock { if (closed) deny(Reason.CLOSED) }
                signed
            } catch (e: CancellationException) { throw e }
            catch (e: EdgeException) { throw e }
            catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
        }
    }
    /** Cancel and join owned request jobs before closing storage. Safe to call repeatedly. */
    suspend fun close() {
        val jobs = state.withLock { if (closed) null else { closed = true; active.values.toList() } }
        if (jobs == null) { closeCompletion.await(); return }
        try {
            withContext(NonCancellable) {
                jobs.forEach { it.cancel() }; jobs.joinAll()
                try { audit.close() } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
            }
            closeCompletion.complete(Unit)
        } catch (e: Exception) {
            val failure = EdgeException(if (e is EdgeException) e.reason else Reason.AUDIT_UNAVAILABLE)
            closeCompletion.completeExceptionally(failure)
            throw failure
        }
    }
    private fun reason(error: Exception): Reason = when (error) {
        is EdgeException -> error.reason
        is TimeoutCancellationException -> Reason.DEADLINE_EXCEEDED
        is CancellationException -> Reason.CANCELLED
        else -> Reason.PROVIDER_UNAVAILABLE
    }
}
