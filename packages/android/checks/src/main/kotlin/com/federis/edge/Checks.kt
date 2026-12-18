package com.federis.edge.checks

import com.federis.edge.*
import com.federis.edge.cloud.*
import com.federis.edge.catalog.*
import com.federis.edge.rag.*
import kotlinx.coroutines.*
import java.io.*
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator

private fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
private fun aesKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
private fun signed(policy: Policy, key: KeyPair, keyId: String = "authority"): SignedPolicyBundle {
    val bytes = PolicyCodec.encode(policy)
    val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(bytes) }.sign()
    return SignedPolicyBundle(keyId, bytes, signature)
}
private fun policy(revision: Long = 1, limits: Limits = Limits(), cloud: Boolean = false): Policy {
    val now = System.currentTimeMillis()
    return Policy(revision, now - 1000, now + 60_000,
        if (cloud) listOf(Route("remote", "broker", "cloud-model", ProviderKind.CLOUD, "https://broker.example/generate")) else listOf(Route("local", "runtime", "model", ProviderKind.LOCAL)),
        setOf("demo"), setOf("public"), listOf("input"), listOf("output"), allowNetwork = cloud, limits = limits)
}
private class RecordingProvider(
    override val descriptor: ProviderDescriptor = ProviderDescriptor("runtime", "model", ProviderKind.LOCAL),
    var text: String = "approved", var delayMs: Long = 0, var fail: Boolean = false,
    var receipt: ProviderReceipt = ProviderReceipt(descriptor.id, descriptor.modelId, 1)
) : ModelProvider {
    val calls = AtomicInteger()
    var seenInput: String? = null
    var wasCancelled = false
    override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
        calls.incrementAndGet(); seenInput = invocation.input
        try {
            if (delayMs > 0) delay(delayMs)
            if (fail) error("sensitive provider error")
            output.append(text)
            return receipt
        } catch (e: CancellationException) { wasCancelled = true; throw e }
    }
}
private class ProbeGuard(override val id: String, val handler: (String) -> GuardDecision = { GuardDecision.Permit }) : Guardrail {
    override suspend fun inspect(text: String, context: TrustedContext) = handler(text)
}
private class AuditFailure(private val delegate: AuditStore, private val failure: String) : AuditStore {
    override suspend fun append(event: AuditEvent) { if (event.stage == failure) error("storage failure"); delegate.append(event) }
    override suspend fun export(consent: Boolean) = delegate.export(consent)
    override suspend fun close() = delegate.close()
}
private class Clock(var wall: Long = System.currentTimeMillis(), var mono: Long = 1L) : EdgeClock {
    override fun wallMillis() = wall
    override fun monotonicNanos() = mono
}
private class Fixture {
    val directory = Files.createTempDirectory("federis-edge-checks").toFile()
    val signing = ecKey()
    val encryption = aesKey()
    var verifierClock: EdgeClock = SystemEdgeClock
    fun encrypted(name: String): EncryptedBlobStore = EncryptedBlobStore(FileAtomicBlobStore(directory, name), encryption, name)
    fun verifier() = SignedPolicyVerifier(mapOf("authority" to signing.public), encrypted("policy"), verifierClock)
    val audit = EncryptedAuditStore(encrypted("audit"))
    val provider = RecordingProvider()
    suspend fun sdk(
        policy: Policy = policy(),
        config: EdgeConfig = EdgeConfig(if (policy.allowNetwork) "remote" else "local", policy.routes.map { it.id }.toSet(), setOf("demo"), setOf("public"), offline = !policy.allowNetwork),
        guards: Map<String, Guardrail> = mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output")),
        providers: Map<String, ModelProvider> = mapOf(provider.descriptor.id to provider),
        context: ContextResolver = ContextResolver { TrustedContext(Assurance.SERVER_VERIFIED, setOf("demo"), setOf("public")) },
        resources: ResourceProbe = ResourceProbe { ResourceState(Long.MAX_VALUE, 100) },
        audit: AuditStore = this.audit,
        bundle: SignedPolicyBundle = signed(policy, signing)
    ) = FederisEdge.initialize(config, bundle, verifier(), providers, guards, context, resources, audit, verifierClock)
}
private fun denied(result: Completion, reason: Reason) {
    check(result is Completion.Denied && result.reason == reason) { "Expected $reason, got $result" }
}
private suspend fun fails(reason: Reason, action: suspend () -> Unit) {
    try { action(); error("Expected $reason") } catch (e: EdgeException) { check(e.reason == reason) { "Expected $reason, got ${e.reason}" } }
}
private class LocalHttps(private val directory: File) : AutoCloseable {
    val calls = AtomicInteger()
    var redirect = false
    var delayMs = 0L
    var response = ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { out ->
        out.writeInt(0x46454231); out.writeUTF("broker"); out.writeUTF("cloud-model"); out.writeInt(1); out.writeInt(2); out.write("ok".toByteArray())
    } }.toByteArray()
    private val savedFactory = javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory()
    private val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
    private val server: com.sun.net.httpserver.HttpsServer
    val endpoint: String
    init {
        val keystoreFile = File(directory, "tls-tests.p12")
        val process = ProcessBuilder(File(System.getProperty("java.home"), "bin/keytool").absolutePath,
            "-genkeypair", "-alias", "server", "-keystore", keystoreFile.absolutePath, "-storetype", "PKCS12",
            "-storepass", "development-tests", "-keypass", "development-tests", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-validity", "1", "-noprompt")
            .redirectErrorStream(true).start()
        val output = process.inputStream.readBytes()
        check(process.waitFor() == 0) { "Local certificate generation failed: ${output.size} diagnostic bytes" }
        val store = java.security.KeyStore.getInstance("PKCS12").apply { keystoreFile.inputStream().use { load(it, "development-tests".toCharArray()) } }
        val keys = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, "development-tests".toCharArray()) }
        val trust = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val tls = javax.net.ssl.SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trust.trustManagers, null) }
        // Only this test process trusts its ephemeral localhost certificate. SDK production TLS is unchanged.
        javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(tls.socketFactory)
        server = com.sun.net.httpserver.HttpsServer.create(java.net.InetSocketAddress("localhost", 0), 0)
        server.httpsConfigurator = com.sun.net.httpserver.HttpsConfigurator(tls)
        server.executor = executor
        server.createContext("/generate") { exchange ->
            try {
                calls.incrementAndGet(); exchange.requestBody.use { it.readBytes() }
                if (delayMs > 0) Thread.sleep(delayMs)
                if (redirect) {
                    exchange.responseHeaders.set("Location", "https://localhost:${server.address.port}/generate")
                    exchange.sendResponseHeaders(307, -1)
                } else {
                    exchange.responseHeaders.set("Content-Type", "application/vnd.federis.edge-broker-v1")
                    exchange.sendResponseHeaders(200, response.size.toLong()); exchange.responseBody.use { it.write(response) }
                }
            } catch (_: Exception) { } finally { exchange.close() }
        }
        server.start()
        endpoint = "https://localhost:${server.address.port}/generate"
    }
    fun removeTestTrust() { javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(savedFactory) }
    override fun close() { server.stop(0); executor.shutdownNow(); javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(savedFactory) }
}
private suspend fun realCloudSDK(f: Fixture, endpoint: String, limits: Limits = Limits()): FederisEdge {
    val p = policy(limits = limits, cloud = true).copy(routes = listOf(Route("remote", "broker", "cloud-model", ProviderKind.CLOUD, endpoint)))
    val broker = BrokerCloudProvider("broker", "cloud-model", endpoint,
        CredentialResolver { ScopedCredential("local-test-token", "broker", System.currentTimeMillis() + 60_000) })
    return f.sdk(p, providers = mapOf("broker" to broker))
}
private val request = Request("hello", "demo", "public")
private var passed = 0
private suspend fun test(name: String, action: suspend (Fixture) -> Unit) {
    val fixture = Fixture()
    try { action(fixture); passed++; println("PASS $name") } finally { fixture.directory.deleteRecursively() }
}
/** Simulated host-reported data only: does not execute an AI model or establish physical measurements. */
private suspend fun rolloutDraft(revision: Long, artifactByte: String = "b", profile: String = "test-profile",
    limits: Limits = Limits(), assurance: Assurance = Assurance.PLATFORM_VERIFIED,
    acceptance: DeploymentAcceptance = DeploymentAcceptance(), delayMs: Long = 0,
    exerciseExampleAgainst: LocalDeploymentDraft? = null, policyLifetimeMs: Long = 60_000, runtime: String = "fake-v1"): LocalDeploymentDraft {
    val f = Fixture()
    try {
        val artifact = ModelArtifact("test/model", artifactByte.repeat(40), "model.gguf", 100, artifactByte.repeat(64), "test-license", false,
            setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
        val review = ArtifactReviewReference(artifact.repository, artifact.revision, artifact.filename, artifact.sha256, artifact.license!!, "simulated-review")
        val feature = LocalFeature(Route("local", "runtime", artifact.identity, ProviderKind.LOCAL), "demo", "public", limits)
        val p = policy(revision = revision, limits = limits).copy(routes = listOf(feature.route), minimumAssurance = assurance,
            expiresAtMillis = System.currentTimeMillis() + policyLifetimeMs)
        val provider = RecordingProvider(ProviderDescriptor("runtime", artifact.identity, ProviderKind.LOCAL), delayMs = delayMs)
        val sdk = f.sdk(p, feature.configuration(), providers = mapOf("runtime" to provider))
        try {
            val suite = LocalEvaluationSuite("test-suite", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved"))))
            val env = EvaluationEnvironment(profile, runtime, artifact.sha256, EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
            val reports = List(acceptance.minimumRuns) { LocalModelEvaluation.run(sdk, feature, suite, env) }
            val result = LocalDeploymentReview.draft(feature, p, artifact, review, suite, env, reports, acceptance)
            check(provider.calls.get() == acceptance.minimumRuns && result.status == DeploymentReviewStatus.READY_FOR_OWNER_REVIEW)
            if (exerciseExampleAgainst != null) {
                val bytes = com.federis.edge.examples.reviewDeploymentCandidate(feature, p, artifact, review, suite, env, reports, exerciseExampleAgainst, true)!!
                check(bytes.size <= LocalDeploymentHandoff.MAX_BYTES && bytes.toString(Charsets.UTF_8).contains("federis-edge-deployment-review-v1"))
                check(provider.calls.get() == acceptance.minimumRuns)
            }
            return result.draft!!
        } finally { sdk.close() }
    } finally { f.directory.deleteRecursively() }
}
fun main(args: Array<String>) = runBlocking {
    if ("--catalog-live" in args) { catalogLiveCheck(); return@runBlocking }
    if ("--emit-swift-profile-fixture" in args) {
        // Development-only cross-language ABI fixture; no private key is written or emitted.
        val key = ecKey()
        val p = Policy(1, 1_700_000_000_000, 1_700_000_060_000, listOf(Route("local", "fake", "fake-model", ProviderKind.LOCAL)),
            setOf("demo"), setOf("public"), listOf("input"), listOf("output"), limits = Limits(maxOutputTokens = 16, minAvailableMemoryBytes = 100, minBatteryPercent = 10))
        val b64 = java.util.Base64.getEncoder()
        println("FEP1_FIXTURE\t${b64.encodeToString(key.public.encoded)}\t${b64.encodeToString(SignedPolicyBundleCodec.encode(signed(p, key)))}")
        return@runBlocking
    }
    passed += catalogChecks()
    passed += recommenderChecks()
    passed += ragChecks()
    passed += vectorStoreChecks()

    test("configured GGUF host fixture remains inside signed execution and audit") { f ->
        val bytes=java.nio.ByteBuffer.allocate(128).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply { put("GGUF".toByteArray()); putInt(3); putLong(1); putLong(1) }.array()
        val hash=java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val artifact=ModelArtifact("test/gguf","a".repeat(40),"fixture.gguf",bytes.size.toLong(),hash,"mit",false,setOf(Modality.TEXT),setOf(ModelCapability.TEXT_GENERATION))
        val file=File(f.directory,"fixture.gguf").apply { writeBytes(bytes) }; val device=DeviceHardware(8,listOf("arm64-v8a"),8L shl 30,4L shl 30,0x30002,null,null)
        var calls=0
        val configured=GgufModels.configureCpu(DownloadedModel(artifact,file),device,ModelDownloadConsent(false,true,artifact.repository,artifact.revision,hash,"mit"),GgufHostReview("test-runtime","b".repeat(64),setOf("mit"),"synthetic fixture",true),LocalModelLoader { object:ManagedLocalRuntime {
            override suspend fun generate(input:String,limits:Limits,output:OutputSink):Int { calls++; output.append("approved fixture"); return 1 }
            override suspend fun close()=Unit
        } })
        val route=Route("local",artifact.identity,artifact.identity,ProviderKind.LOCAL); val p=policy().copy(routes=listOf(route)); val sdk=f.sdk(p,providers=mapOf(artifact.identity to configured.provider),guards=mapOf("input" to ProbeGuard("input") { if(it=="blocked") GuardDecision.Block else GuardDecision.Permit },"output" to ProbeGuard("output")))
        try {
            denied(sdk.generate(Request("blocked","demo","public")),Reason.GUARD_BLOCKED); check(calls==0)
            check((sdk.generate(Request("hello","demo","public")) as Completion.Approved).text=="approved fixture" && calls==1)
            check(sdk.exportAudit(true).any { it.stage=="terminal"&&it.providerId==artifact.identity&&it.reason=="ALLOWED" })
        } finally { sdk.close(); configured.runtime.close() }
    }

    test("shared Android-authored signed FEP1 fixture is independently valid") { f ->
        val fixture = File(File(args.first()).parentFile, "signed-local-v1.tsv").readText().trim().split('\t')
        check(fixture.size == 3 && fixture.first() == "FEP1_FIXTURE")
        val b64 = java.util.Base64.getDecoder()
        val key = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(b64.decode(fixture[1])))
        val bundle = SignedPolicyBundleCodec.decode(b64.decode(fixture[2]))
        val clock = Clock(1_700_000_001_000, 1)
        val provider = HostLocalProvider("fake", "fake-model") { _, _, sink -> sink.append("approved"); 1 }
        val sdk = FederisEdge.initialize(EdgeConfig("local", setOf("local"), setOf("demo"), setOf("public")), bundle,
            SignedPolicyVerifier(mapOf("authority" to key), f.encrypted("interop-policy"), clock), mapOf("fake" to provider),
            mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output")),
            ContextResolver { TrustedContext(Assurance.PLATFORM_VERIFIED, setOf("demo"), setOf("public")) },
            ResourceProbe { ResourceState(1000, 100) }, f.audit, clock)
        check((sdk.generate(Request("hello", "demo", "public")) as Completion.Approved).text == "approved"); sdk.close()
    }
    test("Swift-authored signed audit fixture verifies independently on JVM") { _ ->
        val fields = File(File(args.first()).parentFile, "signed-audit-swift-v1.tsv").readText().trim().split('\t')
        check(fields.size == 3 && fields[0] == "FEAS_FIXTURE")
        val b64 = java.util.Base64.getDecoder()
        val key = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(b64.decode(fields[1])))
        val challenge = ByteArray(32) { it.toByte() }
        val verified = AuditExportVerifier.verify(b64.decode(fields[2]), "swift-fixture", challenge, key)
        check(verified.exportedAtMillis == 1_700_000_001_000 && verified.events.single() == AuditEvent(
            UUID.fromString("00112233-4455-6677-8899-aabbccddeeff"), 7, "fake", "fake-model", "terminal", "ALLOWED", 1_700_000_000_000, 12))
    }
    test("cross-platform evaluation suite digest is canonical") { _ ->
        val suite = LocalEvaluationSuite("interop-suite", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved")),
            EvaluationCase("blocked", "blocked-input", EvaluationExpectation.Denial(Reason.GUARD_BLOCKED))))
        check(suite.digest == "47521cbb45d36d5e068e566c6be1e460a2cca32ae0503623050881d8af0927e3")
    }

    test("consented bounded audio through real governed coordinator and metadata-only audit") { f ->
        val original = byteArrayOf(4, 1, 8, 2); val clip = Pcm16AudioClip(original); original[0] = 0
        var guardCalls = 0; var runtimeCalls = 0
        val audio = LocalAudioFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public",
            AudioContentGuard { guardCalls++; check(it.pcmLittleEndian.contentEquals(byteArrayOf(4, 1, 8, 2))); true },
            LocalAudioTextRuntime { data, _, sink -> runtimeCalls++; check(data.samples == 2 && data.sampleRateHz == 16000); sink.append("transcript"); 1 })
        val sdk = f.sdk(config = audio.configuration(), providers = audio.providers())
        fails(Reason.POLICY_DENIED) { audio.transcribe(sdk, clip, false) }
        check(runtimeCalls == 0 && guardCalls == 0)
        val result = audio.transcribe(sdk, clip, true) as Completion.Approved
        check(result.text == "transcript" && runtimeCalls == 1 && guardCalls == 1)
        val events = sdk.exportAudit(true); check(events.map { it.stage } == listOf("preflight", "terminal"))
        check(events.all { it.requestId == result.requestId && it.providerId == "runtime" && it.modelId == "model" } && events.none { it.toString().contains("transcript") })
        sdk.close()
    }
    test("audio guard denial and guard failure never reach the speech adapter") { f ->
        val fixedPolicy = policy()
        for (guard in listOf(AudioContentGuard { false }, AudioContentGuard { error("unavailable") })) {
            var calls = 0
            val audio = LocalAudioFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public", guard,
                LocalAudioTextRuntime { _, _, _ -> calls++; 1 })
            val audit = EncryptedAuditStore(f.encrypted("audio-${UUID.randomUUID()}"))
            val sdk = f.sdk(policy = fixedPolicy, config = audio.configuration(), providers = audio.providers(), audit = audit)
            val result = audio.transcribe(sdk, Pcm16AudioClip(byteArrayOf(1, 0)), true)
            check(result is Completion.Denied && result.reason in setOf(Reason.GUARD_BLOCKED, Reason.GUARD_UNAVAILABLE) && calls == 0)
            sdk.close()
        }
    }
    test("audio preflight audit or input denial prevents even the media guard; final output denial leaks nothing") { f ->
        val fixedPolicy = policy()
        var guardCalls = 0; var calls = 0
        val audio = LocalAudioFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public",
            AudioContentGuard { guardCalls++; true }, LocalAudioTextRuntime { _, _, sink -> calls++; sink.append("blocked-output"); 1 })
        val clip = Pcm16AudioClip(byteArrayOf(1, 0))
        val missingAudit = f.sdk(policy = fixedPolicy, config = audio.configuration(), providers = audio.providers(), audit = AuditFailure(EncryptedAuditStore(f.encrypted("audio-no-audit")), "preflight"))
        denied(audio.transcribe(missingAudit, clip, true), Reason.AUDIT_UNAVAILABLE); check(calls == 0 && guardCalls == 0); missingAudit.close()
        val blockedInput = f.sdk(policy = fixedPolicy, config = audio.configuration(), providers = audio.providers(), guards = mapOf("input" to ProbeGuard("input") { GuardDecision.Block }, "output" to ProbeGuard("output")), audit = EncryptedAuditStore(f.encrypted("audio-input")))
        denied(audio.transcribe(blockedInput, clip, true), Reason.GUARD_BLOCKED); check(calls == 0 && guardCalls == 0); blockedInput.close()
        val blockedOutput = f.sdk(policy = fixedPolicy, config = audio.configuration(), providers = audio.providers(), guards = mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output") { GuardDecision.Block }), audit = EncryptedAuditStore(f.encrypted("audio-output")))
        denied(com.federis.edge.examples.transcribeLocalClip(audio, blockedOutput, byteArrayOf(2, 0), true), Reason.GUARD_BLOCKED)
        check(calls == 1 && guardCalls == 1); blockedOutput.close()
    }
    test("audio bounds, unregistered ticket and different provider cannot release audio result") { f ->
        val fixedPolicy = policy()
        fails(Reason.RESOURCE_LIMIT) { Pcm16AudioClip(byteArrayOf(1)) }
        fails(Reason.RESOURCE_LIMIT) { Pcm16AudioClip(ByteArray(480_002)) }
        val feature = LocalAudioFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public", AudioContentGuard { true }, LocalAudioTextRuntime { _, _, _ -> error("must not execute") })
        val sdk = f.sdk(policy = fixedPolicy, config = feature.configuration(), providers = feature.providers(), audit = EncryptedAuditStore(f.encrypted("audio-no-ticket")))
        denied(sdk.generate(request), Reason.POLICY_DENIED); sdk.close()
        val different = f.sdk(policy = fixedPolicy, config = feature.configuration(), audit = EncryptedAuditStore(f.encrypted("audio-other")))
        fails(Reason.POLICY_DENIED) { feature.transcribe(different, Pcm16AudioClip(byteArrayOf(1, 0)), true) }; different.close()
    }
    test("bounded consented RGB image through shared signed pipeline and immutable buffer") { f ->
        val pixels = byteArrayOf(1, 2, 3); val image = Rgb24Image(1, 1, pixels); pixels[0] = 0
        var guards = 0; var calls = 0
        val feature = LocalImageFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public",
            ImageContentGuard { guards++; check(it.pixels.contentEquals(byteArrayOf(1, 2, 3))); true },
            LocalImageTextRuntime { i, _, sink -> calls++; check(i.width == 1 && i.height == 1); sink.append("description"); 1 })
        val sdk = f.sdk(config = feature.configuration(), providers = feature.providers())
        fails(Reason.POLICY_DENIED) { feature.describe(sdk, image, false) }; check(guards == 0 && calls == 0)
        val result = feature.describe(sdk, image, true) as Completion.Approved
        check(result.text == "description" && calls == 1 && guards == 1 && sdk.exportAudit(true).size == 2); sdk.close()
    }
    test("direct visual index governs both modalities, guard and consent denial, ranked opaque IDs") { f ->
        val ir=Route("image","pixels","joint-v1",ProviderKind.LOCAL); val tr=Route("text","query","joint-v1",ProviderKind.LOCAL)
        var imageCalls=0;var textCalls=0;var imageAllowed=true;var access=true
        val feature=VisualEmbeddingFeature(ir,tr,2,"demo","private",ImageContentGuard{imageAllowed},LocalVisualEmbeddingRuntime { i,_ -> imageCalls++;if(i.pixels[0]==1.toByte())floatArrayOf(1f,0f)else floatArrayOf(0f,1f)},LocalEmbeddingRuntime{ _,_ ->textCalls++;floatArrayOf(1f,0f)})
        val p=policy().copy(routes=listOf(ir,tr),classifications=setOf("private"))
        val sdk=f.sdk(policy=p,config=feature.configuration(),providers=feature.providers(),context=ContextResolver { TrustedContext(Assurance.SERVER_VERIFIED,setOf("demo"),setOf("private")) })
        try{
            val store=InMemoryRagIndexStore(feature.identity(),RagStorageLimits());val index=VisualIndex(sdk,feature,store,DocumentAccess{_,_->access})
            val first=Rgb24Image(1,1,byteArrayOf(1,0,0));val other=Rgb24Image(1,1,byteArrayOf(2,0,0))
            check(runCatching{index.index("first",first,false)}.isFailure && imageCalls==0)
            imageAllowed=false;check(runCatching{index.index("first",first,true)}.isFailure && imageCalls==0 && store.snapshot().documents.isEmpty());imageAllowed=true
            index.index("first",first,true);index.index("other",other,true)
            check(index.searchText("red",true).first().documentId=="first" && index.searchImage(other,true).first().documentId=="other")
            access=false;check(runCatching{index.searchText("red",true)}.isFailure && textCalls==1 && imageCalls==3)
            check(store.snapshot().documents.values.flatten().all { it.text=="visual" })
        } finally {sdk.close()}
    }
    test("RGB image denial and pixel bounds never call vision runtime") { f ->
        fails(Reason.RESOURCE_LIMIT) { Rgb24Image(1024, 1024, ByteArray(3)) }
        fails(Reason.RESOURCE_LIMIT) { Rgb24Image(1, 1, ByteArray(4)) }
        fails(Reason.RESOURCE_LIMIT) { Rgb24Image(-1, 1, ByteArray(3)) }
        val feature = LocalImageFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public", ImageContentGuard { false },
            LocalImageTextRuntime { _, _, _ -> error("vision runtime must not run") })
        val sdk = f.sdk(config = feature.configuration(), providers = feature.providers())
        denied(com.federis.edge.examples.describeLocalImage(feature, sdk, 1, 1, ByteArray(3), true), Reason.GUARD_BLOCKED); sdk.close()
    }
    test("image upscale releases guarded pixels only through signed pipeline with opaque text tickets") { f ->
        val fixedPolicy = policy(); val route = Route("local", "runtime", "model", ProviderKind.LOCAL); var inputs = 0; var outputs = 0; var calls = 0; val seen = mutableListOf<String>()
        val feature = com.federis.edge.examples.GovernedImageUpscale(route, "demo", "public", 2, ImageContentGuard { inputs++; true },
            com.federis.edge.examples.ImageOutputGuard { s, o -> outputs++; check(s.width == 1 && o.width == 2); true },
            com.federis.edge.examples.LocalImageUpscaleRuntime { i, k, l -> calls++; com.federis.edge.examples.NearestNeighbourUpscaleRuntime.upscale(i, k, l) })
        val text = mapOf("input" to ProbeGuard("input") { seen += it; GuardDecision.Permit }, "output" to ProbeGuard("output") { seen += it; GuardDecision.Permit })
        val sdk = f.sdk(policy = fixedPolicy, config = feature.configuration(), providers = feature.providers(), guards = text)
        fails(Reason.CONFIG_INVALID) { com.federis.edge.examples.GovernedImageUpscale(route, "demo", "public", 1, ImageContentGuard { true }, com.federis.edge.examples.ImageOutputGuard { _, _ -> true }, com.federis.edge.examples.NearestNeighbourUpscaleRuntime) }
        fails(Reason.POLICY_DENIED) { feature.upscale(sdk, Rgb24Image(1, 1, byteArrayOf(1, 2, 3)), false) }
        fails(Reason.RESOURCE_LIMIT) { feature.upscale(sdk, Rgb24Image(600, 1, ByteArray(1800)), true) }
        check(inputs == 0 && calls == 0 && sdk.exportAudit(true).isEmpty())
        val result = feature.upscale(sdk, Rgb24Image(1, 1, byteArrayOf(1, 2, 3)), true) as com.federis.edge.examples.ImageCompletion.Approved
        check(result.image.width == 2 && result.image.height == 2 && result.image.pixels.contentEquals(ByteArray(12) { (it % 3 + 1).toByte() }))
        check(inputs == 1 && outputs == 1 && calls == 1 && seen.size == 2 && seen[0].startsWith("image-in-") && seen[1].startsWith("image-out-"))
        check(sdk.exportAudit(true).map { it.stage to it.reason } == listOf("preflight" to "ALLOWED", "terminal" to "ALLOWED"))
        denied(sdk.generate(Request("image-in-forged", "demo", "public")), Reason.POLICY_DENIED); sdk.close()
        val different = f.sdk(policy = fixedPolicy, config = feature.configuration(), audit = EncryptedAuditStore(f.encrypted("upscale-other")))
        fails(Reason.POLICY_DENIED) { feature.upscale(different, Rgb24Image(1, 1, ByteArray(3)), true) }; different.close()
    }
    test("image upscale denials are audited and never release generated pixels") { f ->
        val fixedPolicy = policy(); val route = Route("local", "runtime", "model", ProviderKind.LOCAL); val image = Rgb24Image(1, 1, ByteArray(3))
        suspend fun outcome(name: String, input: ImageContentGuard = ImageContentGuard { true },
                            output: com.federis.edge.examples.ImageOutputGuard = com.federis.edge.examples.ImageOutputGuard { _, _ -> true },
                            runtime: com.federis.edge.examples.LocalImageUpscaleRuntime = com.federis.edge.examples.NearestNeighbourUpscaleRuntime,
                            textOutput: GuardDecision = GuardDecision.Permit, limits: Limits = Limits()): Reason {
            val feature = com.federis.edge.examples.GovernedImageUpscale(route, "demo", "public", 2, input, output, runtime, limits)
            val sdk = f.sdk(policy = fixedPolicy, config = feature.configuration(), providers = feature.providers(), audit = EncryptedAuditStore(f.encrypted(name)),
                guards = mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output") { textOutput }))
            try {
                val result = feature.upscale(sdk, image, true)
                check(result is com.federis.edge.examples.ImageCompletion.Denied) { "$name released pixels" }
                check(sdk.exportAudit(true).last().let { it.stage == "terminal" && it.reason == result.reason.name })
                return result.reason
            } finally { sdk.close() }
        }
        var runs = 0; var outputChecks = 0
        check(outcome("in-block", input = ImageContentGuard { false }, runtime = { _, _, _ -> runs++; error("must not run") }) == Reason.GUARD_BLOCKED && runs == 0)
        check(outcome("in-fail", input = ImageContentGuard { error("guard detail") }) == Reason.GUARD_UNAVAILABLE)
        check(outcome("out-block", output = { _, _ -> outputChecks++; false }) == Reason.GUARD_BLOCKED && outputChecks == 1)
        check(outcome("out-fail", output = { _, _ -> error("guard detail") }) == Reason.GUARD_UNAVAILABLE)
        check(outcome("dims", runtime = { i, _, _ -> i }, output = { _, _ -> outputChecks++; true }) == Reason.RESOURCE_LIMIT && outputChecks == 1)
        check(outcome("runtime", runtime = { _, _, _ -> error("sensitive runtime detail") }) == Reason.PROVIDER_UNAVAILABLE)
        check(outcome("text-out", textOutput = GuardDecision.Block) == Reason.GUARD_BLOCKED)
        check(outcome("deadline", limits = Limits(timeoutMs = 50), runtime = { _, _, _ -> delay(5_000); error("must be cancelled") },
            output = { _, _ -> outputChecks++; true }) == Reason.DEADLINE_EXCEEDED && outputChecks == 1)
    }
    test("compiled model evaluation recipe runs governed public synthetic cases without raw report content") { f ->
        f.provider.text = "apple"; val feature = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        val sdk = f.sdk(config = feature.configuration(), guards = mapOf("input" to ProbeGuard("input") { if (it.contains("synthetic-blocked-case")) GuardDecision.Block else GuardDecision.Permit }, "output" to ProbeGuard("output")))
        val report = com.federis.edge.examples.evaluateLocalExample(sdk, feature, EvaluationEnvironment("test-profile", "fake-v1", null, EvaluationEvidence.DETERMINISTIC_TEST))
        check(report.results.all { it.outcome == EvaluationOutcome.PASSED } && report.results.last().denialReason == Reason.GUARD_BLOCKED && f.provider.calls.get() == 1)
        check(report.results.none { it.toString().contains("apple") || it.toString().contains("synthetic-blocked-case") })
        check(LocalEvaluationComparison.recommend(listOf(report), 300_000).status == RecommendationStatus.NO_HOST_REPORTED_PHYSICAL_EVIDENCE)
        sdk.close()
    }
    test("evaluation timeout leaves explicit not-run cases and never qualifies incomplete evidence") { f ->
        val feature = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        f.provider.delayMs = 10_000
        val sdk = f.sdk(config = feature.configuration())
        val suite = LocalEvaluationSuite("tiny", 1, listOf(EvaluationCase("first", "synthetic", EvaluationExpectation.ExactText("approved"))))
        val report = LocalModelEvaluation.run(sdk, feature, suite, EvaluationEnvironment("test-profile", "fake-v1", "a".repeat(64), EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL), 50)
        check(report.results.single().outcome == EvaluationOutcome.NOT_RUN)
        check(LocalEvaluationComparison.recommend(listOf(report), 300_000).status == RecommendationStatus.NO_QUALIFYING_RESULT); sdk.close()
    }
    test("evaluation comparison binds exact suite, profile and scope and rejects failed repeated runs") { f ->
        val feature = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        val sdk = f.sdk(config = feature.configuration())
        val suite = LocalEvaluationSuite("tiny", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved"))))
        val changed = LocalEvaluationSuite("tiny", 1, listOf(EvaluationCase("one", "different", EvaluationExpectation.ExactText("approved"))))
        check(suite.digest != changed.digest)
        // Simulated host-reported metadata tests ranking mechanics only. NOT real-model/device evidence.
        val env = EvaluationEnvironment("test-profile", "fake-v1", "a".repeat(64), EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
        val good = LocalModelEvaluation.run(sdk, feature, suite, env)
        val other = LocalModelEvaluation.run(sdk, feature, changed, env)
        check(LocalEvaluationComparison.recommend(listOf(good, other), 300_000).status == RecommendationStatus.INCOMPATIBLE)
        val otherProfile = LocalModelEvaluation.run(sdk, feature, suite, env.copy(deviceProfile = "different-profile"))
        check(LocalEvaluationComparison.recommend(listOf(good, otherProfile), 300_000).status == RecommendationStatus.INCOMPATIBLE)
        check(LocalEvaluationComparison.recommend(listOf(good), 300_000).candidates.single().modelId == "model")
        f.provider.text = "wrong"
        val bad = LocalModelEvaluation.run(sdk, feature, suite, env)
        check(LocalEvaluationComparison.recommend(listOf(good, bad), 300_000).status == RecommendationStatus.NO_QUALIFYING_RESULT)
        sdk.close()
    }
    test("deployment draft requires exact artifact review, policy revision and distinct complete governed runs") { f ->
        val artifact = ModelArtifact("test/model", "a".repeat(40), "model.gguf", 100, "b".repeat(64), "test-license", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
        val review = ArtifactReviewReference(artifact.repository, artifact.revision, artifact.filename, artifact.sha256, artifact.license!!, "local-test-review")
        val feature = LocalFeature(Route("local", "runtime", artifact.identity, ProviderKind.LOCAL), "demo", "public")
        val p = policy().copy(routes = listOf(feature.route))
        val provider = RecordingProvider(ProviderDescriptor("runtime", artifact.identity, ProviderKind.LOCAL))
        val sdk = f.sdk(p, feature.configuration(), providers = mapOf("runtime" to provider), guards = mapOf(
            "input" to ProbeGuard("input") { if (it == "synthetic-blocked") GuardDecision.Block else GuardDecision.Permit }, "output" to ProbeGuard("output")))
        val suite = LocalEvaluationSuite("test-suite", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved")),
            EvaluationCase("deny", "synthetic-blocked", EvaluationExpectation.Denial(Reason.GUARD_BLOCKED))))
        // Simulate host-reported evidence to exercise review mechanics; no real device/model is involved.
        val env = EvaluationEnvironment("test-profile", "fake-v1", artifact.sha256, EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
        val first = LocalModelEvaluation.run(sdk, feature, suite, env); val second = LocalModelEvaluation.run(sdk, feature, suite, env)
        fun draft(reports: List<LocalEvaluationReport>, candidate: Policy = p, reference: ArtifactReviewReference = review,
            environment: EvaluationEnvironment = env) = LocalDeploymentReview.draft(feature, candidate, artifact, reference, suite, environment, reports)
        val ready = draft(listOf(first, second)); check(ready.status == DeploymentReviewStatus.READY_FOR_OWNER_REVIEW)
        val manifest = ready.draft!!; check(manifest.policyRevision == p.revision && manifest.route == feature.route && manifest.runIds.size == 2 && manifest.policyDigest.length == 64)
        check(provider.calls.get() == 2)
        check(draft(listOf(first)).status == DeploymentReviewStatus.INSUFFICIENT_EVIDENCE)
        check(draft(listOf(first, first)).status == DeploymentReviewStatus.INSUFFICIENT_EVIDENCE)
        check(draft(listOf(first, second), reference = review.copy(sha256 = "c".repeat(64))).status == DeploymentReviewStatus.ARTIFACT_REVIEW_MISMATCH)
        check(draft(listOf(first, second), candidate = p.copy(allowNetwork = true)).status == DeploymentReviewStatus.INVALID_POLICY_DRAFT)
        check(draft(listOf(first, second), candidate = p.copy(revision = 2)).status == DeploymentReviewStatus.INCOMPATIBLE_EVIDENCE)
        check(draft(listOf(first, second), candidate = p.copy(expiresAtMillis = p.expiresAtMillis - 1)).status == DeploymentReviewStatus.INCOMPATIBLE_EVIDENCE)
        check(draft(listOf(first, second), environment = env.copy(runtimeRevision = "other-runtime")).status == DeploymentReviewStatus.INCOMPATIBLE_EVIDENCE)
        check(draft(listOf(first, second), environment = env.copy(evidence = EvaluationEvidence.DETERMINISTIC_TEST)).status == DeploymentReviewStatus.SYNTHETIC_EVIDENCE)
        check(provider.calls.get() == 2)
        provider.delayMs = 30
        val slow = List(2) { LocalModelEvaluation.run(sdk, feature, suite, env) }
        check(LocalDeploymentReview.draft(feature, p, artifact, review, suite, env, slow, DeploymentAcceptance(maxCompletionMillis = 1)).status == DeploymentReviewStatus.LATENCY_BUDGET_EXCEEDED)
        sdk.close()
    }
    test("deployment draft denies failed evaluation and rejects expired or weaker policy draft") { f ->
        val artifact = ModelArtifact("test/model", "a".repeat(40), "model.gguf", 100, "b".repeat(64), "test-license", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
        val ref = ArtifactReviewReference(artifact.repository, artifact.revision, artifact.filename, artifact.sha256, artifact.license!!, "simulated-review")
        val feature = LocalFeature(Route("local", "runtime", artifact.identity, ProviderKind.LOCAL), "demo", "public")
        val p = policy().copy(routes = listOf(feature.route)); val provider = RecordingProvider(ProviderDescriptor("runtime", artifact.identity, ProviderKind.LOCAL))
        val sdk = f.sdk(p, feature.configuration(), providers = mapOf("runtime" to provider))
        val suite = LocalEvaluationSuite("test-suite", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved"))))
        val env = EvaluationEnvironment("test-profile", "fake-v1", artifact.sha256, EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
        val good = LocalModelEvaluation.run(sdk, feature, suite, env)
        provider.text = "incorrect"; val bad = LocalModelEvaluation.run(sdk, feature, suite, env)
        check(LocalDeploymentReview.draft(feature, p, artifact, ref, suite, env, listOf(good, bad)).status == DeploymentReviewStatus.FAILED_EVIDENCE)
        val now = System.currentTimeMillis()
        check(LocalDeploymentReview.draft(feature, p.copy(issuedAtMillis = now - 3000, expiresAtMillis = now - 1000), artifact, ref, suite, env, listOf(good, bad)).status == DeploymentReviewStatus.INVALID_POLICY_DRAFT)
        check(LocalDeploymentReview.draft(feature, p.copy(limits = p.limits.copy(maxOutputTokens = 1024)), artifact, ref, suite, env, listOf(good, bad)).status == DeploymentReviewStatus.INVALID_POLICY_DRAFT)
        sdk.close()
    }
    test("rollout regression requires higher policy revision and nonweaker signed restrictions and scope") { _ ->
        val baseline = rolloutDraft(1)
        val candidate = rolloutDraft(2, "c", limits = Limits(maxOutputTokens = 256))
        val compared = LocalDeploymentRegression.compare(baseline, candidate, 30_000)
        check(compared.status == DeploymentRegressionStatus.READY_FOR_OWNER_REVIEW && compared.candidate === candidate)
        check(LocalDeploymentRegression.compare(baseline, baseline).status == DeploymentRegressionStatus.POLICY_REVISION_NOT_INCREASED)
        check(LocalDeploymentRegression.compare(baseline, null).status == DeploymentRegressionStatus.MISSING_REVIEW)
        check(LocalDeploymentRegression.compare(baseline, rolloutDraft(2, "c", profile = "other-device"), 30_000).status == DeploymentRegressionStatus.INCOMPATIBLE_SCOPE)
        check(LocalDeploymentRegression.compare(baseline, rolloutDraft(2, "c", assurance = Assurance.APP_ASSERTED), 30_000).status == DeploymentRegressionStatus.RESTRICTIONS_WEAKENED)
        check(LocalDeploymentRegression.compare(baseline, rolloutDraft(2, "c", limits = Limits(maxConcurrentRequests = 2)), 30_000).status == DeploymentRegressionStatus.RESTRICTIONS_WEAKENED)
        check(LocalDeploymentRegression.compare(baseline, rolloutDraft(2, "c", acceptance = DeploymentAcceptance(maxCompletionMillis = 60_000)), 30_000).status == DeploymentRegressionStatus.ACCEPTANCE_WEAKENED)
    }
    test("rollout latency regression holds and recovery requires fresh higher revision evidence") { _ ->
        val baseline = rolloutDraft(1)
        val slow = rolloutDraft(2, "c", delayMs = 750)
        check(slow.worstObservedMillis > baseline.worstObservedMillis)
        val held = LocalDeploymentRegression.compare(baseline, slow)
        check(held.status == DeploymentRegressionStatus.LATENCY_REGRESSION && held.candidate == null && held.observedLatencyDeltaMillis!! > 0)
        check(LocalDeploymentRegression.compare(slow, baseline, 30_000).status == DeploymentRegressionStatus.POLICY_REVISION_NOT_INCREASED)
        val recovery = rolloutDraft(3)
        check(recovery.artifact == baseline.artifact && recovery.policyDigest != baseline.policyDigest && recovery.policyRevision == 3L)
        check(LocalDeploymentRegression.compare(slow, recovery, 30_000).status == DeploymentRegressionStatus.READY_FOR_OWNER_REVIEW)
    }
    test("expired candidate cannot be proposed by a previously qualifying review") { _ ->
        val baseline = rolloutDraft(1)
        val candidate = rolloutDraft(2, "c", policyLifetimeMs = 3000)
        delay(maxOf(0, candidate.policyExpiresAtMillis - System.currentTimeMillis() + 10))
        val result = LocalDeploymentRegression.compare(baseline, candidate, 30_000)
        check(result.status == DeploymentRegressionStatus.CANDIDATE_POLICY_NOT_CURRENT && result.candidate == null)
    }
    test("rollout handoff binds baseline and candidate model, runtime, policy and device identities") { _ ->
        fun section(json: String, name: String, next: String) = json.substringAfter("\"$name\":{").substringBefore("\"$next\":")
        fun changes(json: String) = json.substringAfter("\"identityChanges\":").substringBefore("]") + "]"
        fun file(a: LocalDeploymentDraft, b: LocalDeploymentDraft) = LocalDeploymentHandoff.exportComparison(a, b, 30_000, true).toString(Charsets.UTF_8)
        val baseline = rolloutDraft(1)
        val modelChange = file(baseline, rolloutDraft(2, "c"))
        val base = section(modelChange, "approvedBaseline", "candidateEvidence"); val cand = modelChange.substringAfter("\"candidateEvidence\":{")
        check(base.contains("b".repeat(64)) && !base.contains("c".repeat(64)) && cand.contains("c".repeat(64)) && !cand.contains("b".repeat(64)))
        check(base.contains("\"runtimeRevision\":\"fake-v1\"") && base.contains("\"deviceProfile\":\"test-profile\"") && base.contains("\"policySha256\":\"${baseline.policyDigest}\""))
        check(modelChange.contains("\"status\":\"READY_FOR_OWNER_REVIEW\"") && changes(modelChange) == "[\"model\",\"policy\"]")
        check(changes(file(baseline, rolloutDraft(2, limits = Limits(maxOutputTokens = 256)))) == "[\"policy\"]")
        val runtime = file(baseline, rolloutDraft(2, runtime = "fake-v2"))
        check(changes(runtime) == "[\"runtime\",\"policy\"]" && runtime.substringAfter("\"candidateEvidence\":{").contains("\"runtimeRevision\":\"fake-v2\""))
        val device = file(baseline, rolloutDraft(2, "c", profile = "other-device"))
        check(changes(device) == "[\"model\",\"policy\",\"device\"]" && device.contains("\"status\":\"INCOMPATIBLE_SCOPE\"") && !device.contains("candidateForOwnerReview"))
        val many = DeploymentAcceptance(minimumRuns = 32)
        check(LocalDeploymentHandoff.exportComparison(rolloutDraft(1, acceptance = many), rolloutDraft(2, "c", acceptance = many), 30_000, true).size <= LocalDeploymentHandoff.MAX_BYTES)
    }
    test("rollout handoff is produced only after consent to an exact metadata summary") { _ ->
        val baseline = rolloutDraft(1); val slow = rolloutDraft(2, "c", delayMs = 750)
        val seen = mutableListOf<com.federis.edge.examples.RolloutHandoffSummary>(); val delivered = mutableListOf<ByteArray>()
        val sink = com.federis.edge.examples.RolloutHandoffDestination { delivered += it }
        val declined = com.federis.edge.examples.handOffRolloutReview(baseline, slow, 0, { seen += it; false }, sink)
        check(!declined.delivered && delivered.isEmpty() && declined.status == DeploymentRegressionStatus.LATENCY_REGRESSION)
        check(seen.single().let { it.baselineModelSha256 == "b".repeat(64) && it.candidateModelSha256 == "c".repeat(64) &&
            it.baselinePolicyRevision == 1L && it.candidatePolicyRevision == 2L && it.deviceProfile == "test-profile" && it.baselineRuns == 2 && it.candidateRuns == 2 })
        check(!com.federis.edge.examples.handOffRolloutReview(baseline, slow, 0, { error("dialog crashed") }, sink).delivered && delivered.isEmpty())
        val held = com.federis.edge.examples.handOffRolloutReview(baseline, slow, 0, { true }, sink)
        check(held.delivered && delivered.single().toString(Charsets.UTF_8).let { it.contains("\"status\":\"LATENCY_REGRESSION\"") && it.contains("\"reviewOnly\":true") && !it.contains("candidateForOwnerReview") })
        fails(Reason.POLICY_DENIED) { LocalDeploymentHandoff.exportComparison(baseline, slow, 0, false) }
    }
    test("rollout handoff does not deliver if the candidate expires during consent") { _ ->
        val baseline = rolloutDraft(1)
        val candidate = rolloutDraft(2, "c", policyLifetimeMs = 3000)
        val result = com.federis.edge.examples.handOffRolloutReview(baseline, candidate, 30_000, { summary ->
            check(summary.status == DeploymentRegressionStatus.READY_FOR_OWNER_REVIEW)
            delay(maxOf(0, candidate.policyExpiresAtMillis - System.currentTimeMillis() + 10))
            true
        }, { error("a changed comparison was delivered without renewed consent") })
        check(!result.delivered && result.status == DeploymentRegressionStatus.CANDIDATE_POLICY_NOT_CURRENT)
    }
    test("deployment evaluation binds current verified bytes and drops evidence across policy update") { f ->
        val feature = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        val p = policy(); val sdk = f.sdk(p, feature.configuration())
        val fingerprint = sdk.localPolicyEvidence(feature)
        check(fingerprint.revision == p.revision && fingerprint.payloadSha256 == java.security.MessageDigest.getInstance("SHA-256")
            .digest(PolicyCodec.encode(p)).joinToString("") { "%02x".format(it.toInt() and 255) })
        fails(Reason.CONFIG_INVALID) { sdk.localPolicyEvidence(LocalFeature(feature.route, "demo", "private")) }
        val suite = LocalEvaluationSuite("binding", 1, listOf(EvaluationCase("one", "synthetic", EvaluationExpectation.ExactText("approved"))))
        val env = EvaluationEnvironment("test-profile", "fake-v1", null, EvaluationEvidence.DETERMINISTIC_TEST)
        f.provider.delayMs = 10_000
        coroutineScope {
            val run = async { LocalModelEvaluation.run(sdk, feature, suite, env) }
            withTimeout(5000) { while (f.provider.calls.get() == 0) delay(1) }
            sdk.updatePolicy(signed(p.copy(revision = 2), f.signing))
            check(run.await().verifiedPolicy == null)
        }
        check(sdk.localPolicyEvidence(feature).revision == 2L)
        sdk.close(); fails(Reason.CLOSED) { sdk.localPolicyEvidence(feature) }
    }
    test("compiled rollout handoff is consented bounded metadata only and held candidate is not proposed") { _ ->
        val baseline = rolloutDraft(1)
        val candidate = rolloutDraft(2, "c", exerciseExampleAgainst = baseline)
        fails(Reason.POLICY_DENIED) { LocalDeploymentHandoff.exportDraft(baseline, false) }
        fails(Reason.POLICY_DENIED) { LocalDeploymentHandoff.exportComparison(baseline, candidate, 1000, false) }
        val bytes = LocalDeploymentHandoff.exportDraft(baseline, true)
        val json = bytes.toString(Charsets.UTF_8)
        check(bytes.size <= LocalDeploymentHandoff.MAX_BYTES && json.contains("\"reviewOnly\":true") && json.contains("\"attested\":false"))
        check(json.contains(baseline.policyDigest) && json.contains(baseline.artifact.sha256) && json.contains(baseline.runIds.first().toString()))
        check(listOf("\"prompt\"", "\"text\"", "\"payload\"", "\"signature\"", "synthetic", "\"approved\"").none(json::contains))
        val ready = LocalDeploymentHandoff.exportComparison(baseline, candidate, 30_000, true).toString(Charsets.UTF_8)
        check(ready.contains("READY_FOR_OWNER_REVIEW") && ready.contains("candidateForOwnerReview"))
        val held = LocalDeploymentHandoff.exportComparison(candidate, baseline, 30_000, true).toString(Charsets.UTF_8)
        check(held.contains("POLICY_REVISION_NOT_INCREASED") && !held.contains("candidateForOwnerReview"))
    }

    test("offline feature builds only the explicitly bound request and local provider") { f ->
        val feature = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        var calls = 0
        val sdk = f.sdk(config = feature.configuration(), providers = feature.providers(LocalRuntime { _, _, sink -> calls++; sink.append("approved"); 1 }))
        check(feature.request("hello") == Request("hello", "demo", "public", "local", false))
        check((sdk.generate(feature.request("hello")) as Completion.Approved).text == "approved")
        denied(sdk.generate(feature.request("hello").copy(purpose = "other")), Reason.POLICY_DENIED)
        denied(sdk.generate(feature.request("hello").copy(routeId = "remote", authorizeCloud = true)), Reason.POLICY_DENIED)
        check(calls == 1); sdk.close()
    }
    test("offline feature rejects cloud routes and invalid identifiers") { _ ->
        fails(Reason.CONFIG_INVALID) { LocalFeature(Route("remote", "broker", "model", ProviderKind.CLOUD, "https://example.com"), "demo", "public") }
        fails(Reason.CONFIG_INVALID) { LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL, "https://example.com"), "demo", "public") }
        fails(Reason.CONFIG_INVALID) { LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "invalid purpose", "public") }
    }
    test("offline feature does not authorize mismatched model or missing signed guards") { f ->
        val feature = LocalFeature(Route("local", "runtime", "other-model", ProviderKind.LOCAL), "demo", "public")
        val runtime = LocalRuntime { _, _, _ -> error("provider must not run") }
        fails(Reason.CONFIG_INVALID) { f.sdk(config = feature.configuration(), providers = feature.providers(runtime)) }
        val matching = LocalFeature(Route("local", "runtime", "model", ProviderKind.LOCAL), "demo", "public")
        fails(Reason.CONFIG_INVALID) { f.sdk(config = matching.configuration(), providers = matching.providers(runtime), guards = emptyMap()) }
    }
    test("signed audit snapshot round trips actual durable request metadata and independent JCA verification") { f ->
        val sdk = f.sdk()
        val response = sdk.generate(request.copy(prompt = "private-prompt-never-export")) as Completion.Approved
        val key = ecKey(); val challenge = ByteArray(32) { (it + 2).toByte() }
        val signer = AuditExportSigner { bytes -> Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(bytes) }.sign() }
        val wire = sdk.exportSignedAudit(true, "inventory", challenge, key.public, signer)
        val verified = AuditExportVerifier.verify(wire, "inventory", challenge, key.public)
        check(verified.events == sdk.exportAudit(true) && verified.events.map { it.requestId } == listOf(response.requestId, response.requestId))
        check(verified.events.map { it.stage } == listOf("preflight", "terminal"))
        check(!wire.toString(Charsets.UTF_8).contains("private-prompt-never-export") && !wire.toString(Charsets.UTF_8).contains(response.text))
        DataInputStream(ByteArrayInputStream(wire)).use { input ->
            check(input.readInt() == 0x46454145)
            val payload = ByteArray(input.readInt()).also(input::readFully)
            val signature = ByteArray(input.readInt()).also(input::readFully)
            check(input.available() == 0)
            check(Signature.getInstance("SHA256withECDSA").apply { initVerify(key.public); update(payload) }.verify(signature))
        }
        sdk.close()
    }
    test("signed audit rejects consent, invalid challenge and closed coordinator before signer") { f ->
        val sdk = f.sdk(); val key = ecKey(); var signerCalls = 0
        val signer = AuditExportSigner { signerCalls++; error("must not call") }
        fails(Reason.POLICY_DENIED) { sdk.exportSignedAudit(false, "inventory", ByteArray(32), key.public, signer) }
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "inventory", ByteArray(31), key.public, signer) }
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "unsafe scope", ByteArray(32), key.public, signer) }
        sdk.close()
        fails(Reason.CLOSED) { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public, signer) }
        check(signerCalls == 0)
    }
    test("signed audit rejects changed bytes, truncation, extra bytes, wrong trust and replay challenge") { f ->
        val sdk = f.sdk(); check(sdk.generate(request) is Completion.Approved)
        val key = ecKey(); val challenge = ByteArray(32) { it.toByte() }
        val wire = sdk.exportSignedAudit(true, "inventory", challenge, key.public) { bytes ->
            Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(bytes) }.sign()
        }
        for (bad in listOf(wire.copyOf().apply { this[40] = (this[40].toInt() xor 1).toByte() },
            wire.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() },
            wire.copyOf(wire.size - 1), wire + byteArrayOf(0), ByteArray(2_097_093))) {
            fails(Reason.AUDIT_UNAVAILABLE) { AuditExportVerifier.verify(bad, "inventory", challenge, key.public) }
        }
        fails(Reason.AUDIT_UNAVAILABLE) { AuditExportVerifier.verify(wire, "inventory", challenge, ecKey().public) }
        fails(Reason.AUDIT_UNAVAILABLE) { AuditExportVerifier.verify(wire, "other", challenge, key.public) }
        fails(Reason.AUDIT_UNAVAILABLE) { AuditExportVerifier.verify(wire, "inventory", ByteArray(32), key.public) }
        sdk.close()
    }
    test("audit export signer failure or wrong key denies delivery without deleting local events") { f ->
        val sdk = f.sdk(); check(sdk.generate(request) is Completion.Approved)
        val key = ecKey(); val other = ecKey(); val before = sdk.exportAudit(true)
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public) { error("sensitive-secret") } }
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public) { bytes ->
            Signature.getInstance("SHA256withECDSA").apply { initSign(other.private); update(bytes) }.sign()
        } }
        check(sdk.exportAudit(true) == before)
        try { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public) { throw CancellationException("cancelled") }; error("Cancellation lost") }
        catch (_: CancellationException) { }
        sdk.close()
    }
    test("audit snapshot rejects unvalidated host audit metadata or excessive event count before signing") { f ->
        val event = AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", 1, 0)
        var events = listOf(event.copy(reason = "raw-prompt-should-not-be-signed"))
        val hostAudit = object : AuditStore {
            override suspend fun append(event: AuditEvent) = Unit
            override suspend fun export(consent: Boolean) = events
            override suspend fun close() = Unit
        }
        val sdk = f.sdk(audit = hostAudit); val key = ecKey(); var called = false
        val signer = AuditExportSigner { called = true; error("unexpected signer") }
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public, signer) }
        events = List(10001) { event }
        fails(Reason.AUDIT_UNAVAILABLE) { sdk.exportSignedAudit(true, "inventory", ByteArray(32), key.public, signer) }
        check(!called); sdk.close()
    }
    test("audit snapshot verifies empty and tool metadata and rejects validly signed malformed format") { f ->
        val sdk = f.sdk(); val key = ecKey(); val challenge = ByteArray(32)
        fun sign(bytes: ByteArray) = Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(bytes) }.sign()
        val empty = sdk.exportSignedAudit(true, "inventory", challenge, key.public) { sign(it) }
        check(AuditExportVerifier.verify(empty, "inventory", challenge, key.public).events.isEmpty())
        f.audit.append(AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "tool-preflight", "AUTHORIZED", 1, 0))
        val wire = sdk.exportSignedAudit(true, "inventory", challenge, key.public) { sign(it) }
        check(AuditExportVerifier.verify(wire, "inventory", challenge, key.public).events.single().stage == "tool-preflight")
        val payload = DataInputStream(ByteArrayInputStream(wire)).use { input ->
            input.readInt(); ByteArray(input.readInt()).also(input::readFully)
        }.apply { this[7] = 2 } // invalid version, authenticated by the correct key
        val malformed = ByteArrayOutputStream().also { stream -> DataOutputStream(stream).use { out ->
            val signature = sign(payload); out.writeInt(0x46454145); out.writeInt(payload.size); out.write(payload); out.writeInt(signature.size); out.write(signature)
        } }.toByteArray()
        fails(Reason.AUDIT_UNAVAILABLE) { AuditExportVerifier.verify(malformed, "inventory", challenge, key.public) }
        sdk.close()
    }

    test("signed host provider registration uses snapshot and actual model identity") { f ->
        val sdk = f.sdk()
        val provider = RecordingProvider(ProviderDescriptor("new-runtime", "new-model", ProviderKind.LOCAL), text = "new-output")
        val next = policy(2).copy(routes = listOf(Route("local", "new-runtime", "new-model", ProviderKind.LOCAL)))
        sdk.updatePolicy(signed(next, f.signing), emptyList(), listOf(provider))
        val result = sdk.generate(request) as Completion.Approved
        check(result.text == "new-output" && result.providerId == "new-runtime" && result.modelId == "new-model")
        check(f.provider.calls.get() == 0 && provider.calls.get() == 1); sdk.close()
    }
    test("provider registration cannot replace or mismatch signed implementation") { f ->
        val sdk = f.sdk()
        val substituted = RecordingProvider()
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2), f.signing), emptyList(), listOf(substituted)) }
        val unknown = RecordingProvider(ProviderDescriptor("new-runtime", "wrong-model", ProviderKind.LOCAL))
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2).copy(routes = listOf(Route("local", "new-runtime", "new-model", ProviderKind.LOCAL))), f.signing), emptyList(), listOf(unknown)) }
        check((sdk.generate(request) as Completion.Approved).policyRevision == 1L); check(unknown.calls.get() == 0); sdk.close()
    }
    test("authored input guard activates only with signed policy and blocks provider") { f ->
        val sdk = f.sdk()
        val guard = GuardrailAuthoring.block(listOf("private-code"))
        val next = PolicyAuthoring.createPolicy(policy(2).copy(inputGuards = listOf("input", guard.id)))
        val bundle = PolicyAuthoring.signPolicy(next, "authority", PolicyPayloadSigner { payload ->
            Signature.getInstance("SHA256withECDSA").apply { initSign(f.signing.private); update(payload) }.sign()
        })
        sdk.updatePolicy(bundle, listOf(guard))
        denied(sdk.generate(request.copy(prompt = "PRIVATE-CODE")), Reason.GUARD_BLOCKED)
        check(f.provider.calls.get() == 0); sdk.close()
    }
    test("authored output guard prevents text delivery") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.block(listOf("approved"))
        sdk.updatePolicy(signed(policy(2).copy(outputGuards = listOf("output", guard.id)), f.signing), listOf(guard))
        denied(sdk.generate(request), Reason.GUARD_BLOCKED); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("authored redaction transforms before provider and reruns guards") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.redact(mapOf("private-code" to "[redacted]"))
        sdk.updatePolicy(signed(policy(2).copy(inputGuards = listOf("input", guard.id)), f.signing), listOf(guard))
        check(sdk.generate(request.copy(prompt = "private-code")) is Completion.Approved)
        check(f.provider.seenInput == "[redacted]"); sdk.close()
    }
    test("missing authored guard preserves active policy and rollback revision") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.block(listOf("private-code"))
        val bundle = signed(policy(2).copy(inputGuards = listOf("input", guard.id)), f.signing)
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(bundle) }
        check((sdk.generate(request) as Completion.Approved).policyRevision == 1L)
        sdk.updatePolicy(bundle, listOf(guard)); denied(sdk.generate(request.copy(prompt = "private-code")), Reason.GUARD_BLOCKED)
        sdk.close()
    }
    test("untrusted signature cannot install new rules") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.block(listOf("approved"))
        fails(Reason.POLICY_INVALID) { sdk.updatePolicy(signed(policy(2).copy(outputGuards = listOf(guard.id)), ecKey()), listOf(guard)) }
        check((sdk.generate(request) as Completion.Approved).policyRevision == 1L); sdk.close()
    }
    test("authored guard cannot replace pre-registered host implementation") { f ->
        val guard = GuardrailAuthoring.block(listOf("approved"))
        val sdk = f.sdk(guards = mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output"), guard.id to ProbeGuard(guard.id)))
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2).copy(outputGuards = listOf(guard.id)), f.signing), listOf(guard)) }
        check((sdk.generate(request) as Completion.Approved).policyRevision == 1L); sdk.close()
    }
    test("authored rule codec identity binds contents and rejects malformed data") { _ ->
        val terms = mutableListOf("private-code")
        val first = GuardrailAuthoring.block(terms); terms[0] = "changed"
        check(first.id == GuardrailAuthoring.block(listOf("private-code")).id)
        check(first.id != GuardrailAuthoring.block(listOf("changed")).id)
        check(first.id != GuardrailAuthoring.block(listOf("private-code"), false).id)
        val encoded = GuardrailAuthoring.encode(first)
        check(GuardrailAuthoring.decode(encoded).id == first.id)
        fails(Reason.CONFIG_INVALID) { GuardrailAuthoring.decode(encoded + byteArrayOf(0)) }
        fails(Reason.CONFIG_INVALID) { GuardrailAuthoring.decode(byteArrayOf(1)) }
        fails(Reason.CONFIG_INVALID) { GuardrailAuthoring.block(emptyList()) }
        fails(Reason.CONFIG_INVALID) { GuardrailAuthoring.redact(mapOf("secret" to "secret-again")) }
    }
    test("invalid authored policy lifetime rejected before signing") { _ ->
        var signs = 0
        fails(Reason.POLICY_INVALID) { PolicyAuthoring.signPolicy(policy().copy(expiresAtMillis = Long.MAX_VALUE), "authority", PolicyPayloadSigner { signs++; ByteArray(8) }) }
        check(signs == 0)
    }
    test("duplicate and unused authored rules reject atomically") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.block(listOf("secret"))
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2), f.signing), listOf(guard)) }
        fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2).copy(inputGuards = listOf(guard.id)), f.signing), listOf(guard, guard)) }
        check((sdk.generate(request) as Completion.Approved).policyRevision == 1L); sdk.close()
    }
    test("authored guards remain bound across subsequent policy updates") { f ->
        val sdk = f.sdk(); val guard = GuardrailAuthoring.block(listOf("secret"))
        val next = policy(2).copy(inputGuards = listOf("input", guard.id))
        sdk.updatePolicy(signed(next, f.signing), listOf(guard))
        sdk.updatePolicy(signed(next.copy(revision = 3), f.signing), listOf(guard))
        denied(sdk.generate(request.copy(prompt = "secret")), Reason.GUARD_BLOCKED)
        sdk.close()
    }

    test("approved metadata and no raw content") { f ->
        val sdk = f.sdk(); val result = sdk.generate(request)
        check(result is Completion.Approved && result.text == "approved")
        val events = sdk.exportAudit(true)
        check(events.map { it.stage } == listOf("preflight", "terminal"))
        check(events.all { it.requestId == result.requestId && it.policyRevision == 1L && it.providerId == "runtime" && it.modelId == "model" })
        check(!events.toString().contains(request.prompt)); sdk.close()
    }
    test("purpose denied before provider") { f ->
        val sdk = f.sdk(); denied(sdk.generate(request.copy(purpose = "unknown")), Reason.POLICY_DENIED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("classification denied before provider") { f ->
        val sdk = f.sdk(); denied(sdk.generate(request.copy(classification = "secret")), Reason.POLICY_DENIED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("unknown route denied") { f ->
        val sdk = f.sdk(); denied(sdk.generate(request.copy(routeId = "missing")), Reason.POLICY_DENIED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("missing guard prevents initialization") { f -> fails(Reason.CONFIG_INVALID) { f.sdk(guards = emptyMap()) } }
    test("unknown provider prevents initialization") { f -> fails(Reason.CONFIG_INVALID) { f.sdk(providers = emptyMap()) } }
    test("provider model mismatch prevents initialization") { f ->
        fails(Reason.CONFIG_INVALID) { f.sdk(providers = mapOf("runtime" to RecordingProvider(ProviderDescriptor("runtime", "other", ProviderKind.LOCAL)))) }
    }
    test("input guard blocks before provider") { f ->
        val sdk = f.sdk(guards = mapOf("input" to LiteralBlockGuard("input", listOf("hello")), "output" to ProbeGuard("output")))
        denied(sdk.generate(request), Reason.GUARD_BLOCKED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("input guard crash fails closed") { f ->
        val sdk = f.sdk(guards = mapOf("input" to ProbeGuard("input") { error("guard crash") }, "output" to ProbeGuard("output")))
        denied(sdk.generate(request), Reason.GUARD_UNAVAILABLE); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("output denial never returns text") { f ->
        val sdk = f.sdk(guards = mapOf("input" to ProbeGuard("input"), "output" to LiteralBlockGuard("output", listOf("approved"))))
        denied(sdk.generate(request), Reason.GUARD_BLOCKED); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("output guard crash never returns text") { f ->
        val sdk = f.sdk(guards = mapOf("input" to ProbeGuard("input"), "output" to ProbeGuard("output") { error("guard crash") }))
        denied(sdk.generate(request), Reason.GUARD_UNAVAILABLE); sdk.close()
    }
    test("redaction is reevaluated before provider") { f ->
        val sdk = f.sdk(guards = mapOf("input" to LiteralRedactionGuard("input", mapOf("hello" to "redacted")), "output" to ProbeGuard("output")))
        check(sdk.generate(request) is Completion.Approved); check(f.provider.seenInput == "redacted"); sdk.close()
    }
    test("transformed input restarts earlier guards") { f ->
        val p = policy().copy(inputGuards = listOf("block", "transform"))
        val sdk = f.sdk(p, guards = mapOf("block" to LiteralBlockGuard("block", listOf("bad")), "transform" to ProbeGuard("transform") { GuardDecision.Transform("bad") }, "output" to ProbeGuard("output")))
        denied(sdk.generate(request), Reason.GUARD_BLOCKED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("transformation cycle bounded") { f ->
        val sdk = f.sdk(guards = mapOf("input" to ProbeGuard("input") { GuardDecision.Transform(if (it == "hello") "other" else "hello") }, "output" to ProbeGuard("output")))
        denied(sdk.generate(request), Reason.GUARD_BLOCKED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("preflight audit failure prevents provider") { f ->
        val sdk = f.sdk(audit = AuditFailure(f.audit, "preflight")); denied(sdk.generate(request), Reason.AUDIT_UNAVAILABLE); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("terminal audit failure suppresses output") { f ->
        val sdk = f.sdk(audit = AuditFailure(f.audit, "terminal")); denied(sdk.generate(request), Reason.AUDIT_UNAVAILABLE); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("full audit queue denies invocation") { f ->
        val tiny = EncryptedAuditStore(f.encrypted("tiny-audit"), maxEvents = 1)
        tiny.append(AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", System.currentTimeMillis(), 0))
        val sdk = f.sdk(audit = tiny); denied(sdk.generate(request), Reason.AUDIT_UNAVAILABLE); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("invalid signature denied") { f ->
        val bundle = signed(policy(), f.signing)
        val payload = bundle.payload; payload[12] = (payload[12].toInt() xor 1).toByte()
        fails(Reason.POLICY_INVALID) { f.sdk(bundle = SignedPolicyBundle("authority", payload, bundle.signature)) }
    }
    test("unknown pinned key denied") { f -> fails(Reason.POLICY_INVALID) { f.sdk(bundle = signed(policy(), f.signing, "unknown")) } }
    test("expired signed policy denied") { f ->
        val p = policy().copy(issuedAtMillis = System.currentTimeMillis() - 20_000, expiresAtMillis = System.currentTimeMillis() - 10_000)
        fails(Reason.POLICY_EXPIRED) { f.sdk(p) }
    }
    test("future issued signed policy denied") { f ->
        val now = System.currentTimeMillis(); fails(Reason.POLICY_INVALID) { f.sdk(policy().copy(issuedAtMillis = now + 10_000, expiresAtMillis = now + 20_000)) }
    }
    test("bounded lifetime enforced") { f -> fails(Reason.POLICY_INVALID) { f.sdk(policy().copy(expiresAtMillis = System.currentTimeMillis() + 172_800_000)) } }
    test("rollback persists across SDK restart") { f ->
        val sdk = f.sdk(policy(2)); sdk.close()
        fails(Reason.POLICY_ROLLBACK) { f.sdk(policy(1)) }
    }
    test("same revision content substitution denied") { f ->
        val p = policy(); val sdk = f.sdk(p); sdk.close()
        fails(Reason.POLICY_ROLLBACK) { f.sdk(p.copy(purposes = setOf("demo", "extra"))) }
    }
    test("invalid update leaves active policy usable") { f ->
        val sdk = f.sdk(); fails(Reason.CONFIG_INVALID) { sdk.updatePolicy(signed(policy(2).copy(inputGuards = listOf("missing")), f.signing)) }
        check(sdk.generate(request) is Completion.Approved); sdk.close()
    }
    test("valid update replaces policy and prevents rollback") { f ->
        val sdk = f.sdk(); sdk.updatePolicy(signed(policy(2), f.signing)); val result = sdk.generate(request)
        check(result is Completion.Approved && result.policyRevision == 2L)
        fails(Reason.POLICY_ROLLBACK) { sdk.updatePolicy(signed(policy(1), f.signing)) }; sdk.close()
    }
    test("clock rollback persists across restart") { f ->
        val clock = Clock(); f.verifierClock = clock
        val p = policy(); val sdk = f.sdk(p); sdk.close(); clock.wall -= 500
        fails(Reason.POLICY_INVALID) { f.sdk(p) }
    }
    test("policy expiry during request suppresses output") { f ->
        val clock = Clock(); f.verifierClock = clock
        val p = policy().copy(expiresAtMillis = clock.wall + 1000)
        val moving = HostLocalProvider("runtime", "model", LocalRuntime { _, _, sink -> clock.wall += 2000; sink.append("late"); 1 })
        val sdk = f.sdk(p, providers = mapOf("runtime" to moving)); denied(sdk.generate(request), Reason.POLICY_EXPIRED); sdk.close()
    }
    test("tampered encrypted policy state denies restart") { f ->
        val p = policy(); val sdk = f.sdk(p); sdk.close()
        val file = File(f.directory, "policy"); val bytes = file.readBytes(); bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte(); file.writeBytes(bytes)
        fails(Reason.POLICY_INVALID) { f.sdk(p) }
    }
    test("file blob store rejects linked state and lock files before the transaction") { f ->
        val unrelated = File(f.directory, "unrelated").apply { writeText("untouched") }
        fun reject(name: String) {
            var entered = false
            val result = runCatching {
                FileAtomicBlobStore(f.directory, name).transaction { entered = true; null to Unit }
            }
            check(result.exceptionOrNull() is java.io.IOException && !entered)
        }
        java.nio.file.Files.createSymbolicLink(File(f.directory, "linked").toPath(), unrelated.toPath())
        java.nio.file.Files.createSymbolicLink(File(f.directory, "locked.lock").toPath(), unrelated.toPath())
        reject("linked")
        reject("locked")
        check(unrelated.readText() == "untouched")
    }
    test("encrypted audit survives restart and detects tampering") { f ->
        val event = AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", System.currentTimeMillis(), 0)
        f.audit.append(event)
        check(EncryptedAuditStore(f.encrypted("audit")).export(true) == listOf(event))
        check(!File(f.directory, "audit").readBytes().toString(Charsets.UTF_8).contains("runtime"))
        val file = File(f.directory, "audit"); val bytes = file.readBytes(); bytes[15] = (bytes[15].toInt() xor 1).toByte(); file.writeBytes(bytes)
        fails(Reason.AUDIT_UNAVAILABLE) { f.audit.export(true) }
    }
    test("export and retention require consent") { f ->
        fails(Reason.POLICY_DENIED) { f.audit.export(false) }
        fails(Reason.POLICY_DENIED) { f.audit.pruneBefore(1, false) }
        f.audit.append(AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", 10, 0))
        check(f.audit.pruneBefore(11, true) == 1); check(f.audit.export(true).isEmpty())
    }
    test("untrusted identity cannot authorize app assertions") { f ->
        val sdk = f.sdk(context = ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) })
        denied(sdk.generate(request), Reason.IDENTITY_UNTRUSTED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("context classification mismatch denied") { f ->
        val sdk = f.sdk(context = ContextResolver { TrustedContext(Assurance.SERVER_VERIFIED, setOf("demo"), setOf("other")) })
        denied(sdk.generate(request), Reason.IDENTITY_UNTRUSTED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("input byte bounds include UTF8") { f ->
        val sdk = f.sdk(policy(limits = Limits(maxInputBytes = 1))); denied(sdk.generate(request.copy(prompt = "é")), Reason.RESOURCE_LIMIT); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("output bounded during accumulation") { f ->
        val sdk = f.sdk(policy(limits = Limits(maxOutputBytes = 3))); denied(sdk.generate(request), Reason.RESOURCE_LIMIT); sdk.close()
    }
    test("reported token budget enforced") { f ->
        f.provider.receipt = ProviderReceipt("runtime", "model", 1000); val sdk = f.sdk(); denied(sdk.generate(request), Reason.RESOURCE_LIMIT); sdk.close()
    }
    test("runtime model identity cannot change") { f ->
        f.provider.receipt = ProviderReceipt("runtime", "other", 1); val sdk = f.sdk(); denied(sdk.generate(request), Reason.POLICY_DENIED); sdk.close()
    }
    test("memory and battery thresholds enforced") { f ->
        val sdk = f.sdk(policy(limits = Limits(minAvailableMemoryBytes = 100, minBatteryPercent = 50)), resources = ResourceProbe { ResourceState(1, 10) })
        denied(sdk.generate(request), Reason.RESOURCE_LIMIT); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("runtime config cannot weaken signed byte restrictions") { f ->
        val sdk = f.sdk(policy(limits = Limits(maxInputBytes = 1)), config = EdgeConfig("local", setOf("local"), setOf("demo"), setOf("public"), limits = Limits(maxInputBytes = 100)))
        denied(sdk.generate(request), Reason.RESOURCE_LIMIT); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("provider failures sanitized and no retry") { f ->
        f.provider.fail = true; val sdk = f.sdk(); val result = sdk.generate(request)
        denied(result, Reason.PROVIDER_UNAVAILABLE); check(!result.toString().contains("sensitive")); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("deadline cancels cooperative provider and frees slot") { f ->
        f.provider.delayMs = 1000; val sdk = f.sdk(policy(limits = Limits(timeoutMs = 200)))
        denied(sdk.generate(request), Reason.DEADLINE_EXCEEDED); check(f.provider.wasCancelled)
        f.provider.delayMs = 0; check(sdk.generate(request) is Completion.Approved); sdk.close()
    }
    test("concurrency rejects excess without a second provider call") { f ->
        f.provider.delayMs = 100; val sdk = f.sdk(); val first = async { sdk.generate(request) }
        while (f.provider.calls.get() == 0) yield()
        denied(sdk.generate(request), Reason.RESOURCE_LIMIT); check(first.await() is Completion.Approved); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("cancellation suppresses delivery") { f ->
        f.provider.delayMs = 1000; val sdk = f.sdk(); val job = launch { sdk.generate(request) }
        while (f.provider.calls.get() == 0) yield()
        job.cancelAndJoin(); check(f.provider.wasCancelled); f.provider.delayMs = 0
        check(sdk.generate(request) is Completion.Approved); sdk.close()
    }
    test("close cancels work and is idempotent") { f ->
        f.provider.delayMs = 1000; val sdk = f.sdk(); val result = async { sdk.generate(request) }
        while (f.provider.calls.get() == 0) yield()
        sdk.close(); denied(result.await(), Reason.CLOSED); denied(sdk.generate(request), Reason.CLOSED); sdk.close()
    }
    test("policy update revokes in-flight execution") { f ->
        f.provider.delayMs = 1000; val sdk = f.sdk(); val result = async { sdk.generate(request) }
        while (f.provider.calls.get() == 0) yield()
        sdk.updatePolicy(signed(policy(2), f.signing)); denied(result.await(), Reason.CANCELLED); check(f.provider.wasCancelled); sdk.close()
    }
    test("evaluate is advisory and never invokes provider") { f ->
        val sdk = f.sdk(); check(sdk.evaluate(request).allowed); check(f.provider.calls.get() == 0)
        denied(sdk.generate(request.copy(purpose = "unknown")), Reason.POLICY_DENIED); sdk.close()
    }
    test("offline route never resolves credentials or sends network") { f ->
        val calls = AtomicInteger(); val credentials = AtomicInteger()
        val broker = BrokerCloudProvider("broker", "cloud-model", "https://broker.example/generate", CredentialResolver { credentials.incrementAndGet(); ScopedCredential("secret", "broker", System.currentTimeMillis() + 1000) }, BrokerTransport { _, _, _, _, _ -> calls.incrementAndGet(); byteArrayOf() })
        val p = policy().copy(routes = policy().routes + policy(cloud = true).routes, allowNetwork = true)
        val sdk = f.sdk(p, config = EdgeConfig("local", setOf("local"), setOf("demo"), setOf("public")), providers = mapOf("runtime" to f.provider, "broker" to broker))
        check(sdk.generate(request) is Completion.Approved)
        denied(sdk.generate(request.copy(routeId = "remote", authorizeCloud = true)), Reason.NETWORK_FORBIDDEN)
        check(calls.get() == 0 && credentials.get() == 0); sdk.close()
    }
    test("cloud requires per-request authorization") { f ->
        val broker = BrokerCloudProvider("broker", "cloud-model", "https://broker.example/generate", CredentialResolver { error("must not resolve") })
        val sdk = f.sdk(policy(cloud = true), providers = mapOf("broker" to broker))
        denied(sdk.generate(request), Reason.NETWORK_FORBIDDEN); sdk.close()
    }
    test("cloud broker processes governed input and never retries") { f ->
        val calls = AtomicInteger()
        val broker = BrokerCloudProvider("broker", "cloud-model", "https://broker.example/generate", CredentialResolver { ScopedCredential("short-lived", "broker", System.currentTimeMillis() + 60_000) }, BrokerTransport { endpoint, body, credential, _, _ ->
            check(endpoint == "https://broker.example/generate" && credential.toString() == "ScopedCredential(redacted)")
            DataInputStream(ByteArrayInputStream(body)).use { input ->
                check(input.readInt() == 0x46454231); input.readUTF(); check(input.readUTF() == "cloud-model"); input.readInt(); input.readInt()
                val prompt = ByteArray(input.readInt()); input.readFully(prompt); check(prompt.toString(Charsets.UTF_8) == "hello")
            }
            calls.incrementAndGet()
            ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { out -> out.writeInt(0x46454231); out.writeUTF("broker"); out.writeUTF("cloud-model"); out.writeInt(1); out.writeInt(2); out.write("ok".toByteArray()) } }.toByteArray()
        })
        val sdk = f.sdk(policy(cloud = true), providers = mapOf("broker" to broker))
        val result = sdk.generate(request.copy(authorizeCloud = true)); check(result is Completion.Approved && result.text == "ok"); check(calls.get() == 1); sdk.close()
    }
    test("expired cloud credential denied without transport") { f ->
        val calls = AtomicInteger()
        val broker = BrokerCloudProvider("broker", "cloud-model", "https://broker.example/generate", CredentialResolver { ScopedCredential("secret", "broker", 1) }, BrokerTransport { _, _, _, _, _ -> calls.incrementAndGet(); byteArrayOf() })
        val sdk = f.sdk(policy(cloud = true), providers = mapOf("broker" to broker))
        denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.PROVIDER_UNAVAILABLE); check(calls.get() == 0); sdk.close()
    }
    test("insecure endpoint denied by signed policy codec") { _ ->
        fails(Reason.POLICY_INVALID) { PolicyCodec.encode(policy(cloud = true).copy(routes = listOf(Route("remote", "broker", "cloud-model", ProviderKind.CLOUD, "http://broker.example")))) }
    }
    test("local runtime bridge executes with bounded output") { f ->
        val runtime = HostLocalProvider("runtime", "model", LocalRuntime { input, limits, output -> check(input == "hello" && limits.maxOutputTokens == 512); output.append("one "); output.append("two"); 2 })
        val sdk = f.sdk(providers = mapOf("runtime" to runtime)); val result = sdk.generate(request)
        check(result is Completion.Approved && result.text == "one two"); sdk.close()
    }
    test("atomic audit transactions preserve concurrent writers") { f ->
        coroutineScope {
            repeat(10) { index -> launch(Dispatchers.Default) { EncryptedAuditStore(f.encrypted("audit")).append(AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", index.toLong(), 0)) } }
        }
        check(f.audit.export(true).size == 10)
    }
    test("restrictive policy update removes previously allowed purpose") { f ->
        val sdk = f.sdk(); sdk.updatePolicy(signed(policy(2).copy(purposes = setOf("other")), f.signing))
        denied(sdk.generate(request), Reason.POLICY_DENIED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("restrictive policy update removes previously allowed route") { f ->
        val sdk = f.sdk(); val changed = policy(2).copy(routes = listOf(Route("other", "runtime", "model", ProviderKind.LOCAL)))
        sdk.updatePolicy(signed(changed, f.signing)); denied(sdk.generate(request), Reason.POLICY_DENIED); check(f.provider.calls.get() == 0); sdk.close()
    }
    check(args.size == 1) { "Shared fixture file is required" }
    val rows = File(args[0]).readLines().drop(1)
    for (row in rows) {
        val cells = row.split('\t'); check(cells.size == 10)
        test("shared fixture ${cells[0]}") { f ->
            val sdk = f.sdk(policy(limits = Limits(maxInputBytes = cells[6].toInt(), maxOutputBytes = cells[7].toInt())),
                guards = mapOf("input" to ProbeGuard("input") { if (cells[4].toBooleanStrict()) GuardDecision.Permit else GuardDecision.Block },
                    "output" to ProbeGuard("output") { if (cells[5].toBooleanStrict()) GuardDecision.Permit else GuardDecision.Block }))
            val result = sdk.generate(Request(cells[1], cells[2], cells[3]))
            if (cells[8] == "ALLOWED") check(result is Completion.Approved) else denied(result, Reason.valueOf(cells[8]))
            check(f.provider.calls.get() == cells[9].toInt()); sdk.close()
        }
    }
    test("real HTTPS transport executes exactly one bounded POST") { f ->
        LocalHttps(f.directory).use { server ->
            val sdk = realCloudSDK(f, server.endpoint)
            val result = sdk.generate(request.copy(authorizeCloud = true)); check(result is Completion.Approved && result.text == "ok")
            check(server.calls.get() == 1); sdk.close()
        }
    }
    test("real HTTPS redirect is blocked with no replay") { f ->
        LocalHttps(f.directory).use { server ->
            server.redirect = true; val sdk = realCloudSDK(f, server.endpoint)
            denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.PROVIDER_UNAVAILABLE)
            check(server.calls.get() == 1); sdk.close()
        }
    }
    test("real HTTPS rejects untrusted certificate before prompt transmission") { f ->
        LocalHttps(f.directory).use { server ->
            server.removeTestTrust(); val sdk = realCloudSDK(f, server.endpoint)
            denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.PROVIDER_UNAVAILABLE)
            check(server.calls.get() == 0); sdk.close()
        }
    }
    test("real HTTPS rejects hostname mismatch before prompt transmission") { f ->
        LocalHttps(f.directory).use { server ->
            val sdk = realCloudSDK(f, server.endpoint.replace("localhost", "127.0.0.1"))
            denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.PROVIDER_UNAVAILABLE)
            check(server.calls.get() == 0); sdk.close()
        }
    }
    test("real HTTPS deadline suppresses delivery and never retries") { f ->
        LocalHttps(f.directory).use { server ->
            server.delayMs = 1000; val sdk = realCloudSDK(f, server.endpoint, Limits(timeoutMs = 200))
            denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.DEADLINE_EXCEEDED)
            check(server.calls.get() <= 1); sdk.close()
        }
    }
    test("real HTTPS response byte overflow suppresses delivery") { f ->
        LocalHttps(f.directory).use { server ->
            server.response = ByteArray(1024); val sdk = realCloudSDK(f, server.endpoint, Limits(maxOutputBytes = 3))
            denied(sdk.generate(request.copy(authorizeCloud = true)), Reason.RESOURCE_LIMIT)
            check(server.calls.get() == 1); sdk.close()
        }
    }
    test("signed provisioning envelope round trip and trailing data denial") { f ->
        val bundle = signed(policy(), f.signing); val encoded = SignedPolicyBundleCodec.encode(bundle)
        val decoded = SignedPolicyBundleCodec.decode(encoded)
        check(decoded.keyId == bundle.keyId && decoded.payload.contentEquals(bundle.payload) && decoded.signature.contentEquals(bundle.signature))
        val sdk = f.sdk(bundle = decoded); check(sdk.generate(request) is Completion.Approved); sdk.close()
        fails(Reason.POLICY_INVALID) { SignedPolicyBundleCodec.decode(encoded + byteArrayOf(1)) }
    }
    test("malformed policy bytes always fail closed") { _ ->
        val random = java.security.SecureRandom()
        repeat(100) {
            val bytes = ByteArray(it + 1).also(random::nextBytes)
            fails(Reason.POLICY_INVALID) { PolicyCodec.decode(bytes) }
            fails(Reason.POLICY_INVALID) { SignedPolicyBundleCodec.decode(bytes) }
        }
    }
    test("monotonic expiry prevents frozen wall-clock extension") { f ->
        val clock = Clock(); f.verifierClock = clock
        val p = policy().copy(expiresAtMillis = clock.wall + 1000)
        val sdk = f.sdk(p); clock.mono += 2_000_000_000
        denied(sdk.generate(request), Reason.POLICY_EXPIRED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("identity resolver failure is sanitized") { f ->
        val sdk = f.sdk(context = ContextResolver { error("secret identity assertion") })
        denied(sdk.generate(request), Reason.IDENTITY_UNTRUSTED); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("resource probe failure denies provider") { f ->
        val sdk = f.sdk(resources = ResourceProbe { error("probe unavailable") })
        denied(sdk.generate(request), Reason.RESOURCE_LIMIT); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("identity revocation after inference suppresses delivery") { f ->
        val resolved = AtomicInteger()
        val sdk = f.sdk(context = ContextResolver { TrustedContext(if (resolved.incrementAndGet() == 1) Assurance.SERVER_VERIFIED else Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) })
        denied(sdk.generate(request), Reason.IDENTITY_UNTRUSTED); check(f.provider.calls.get() == 1); sdk.close()
    }
    test("late adapter chunks rejected after buffered execution") { f ->
        var retained: OutputSink? = null
        val provider = HostLocalProvider("runtime", "model", LocalRuntime { _, _, sink -> retained = sink; sink.append("approved"); 1 })
        val sdk = f.sdk(providers = mapOf("runtime" to provider)); check(sdk.generate(request) is Completion.Approved)
        fails(Reason.PROVIDER_UNAVAILABLE) { retained!!.append("late") }; sdk.close()
    }
    test("close cancels advisory evaluation too") { f ->
        val entered = CompletableDeferred<Unit>()
        val sdk = f.sdk(context = ContextResolver { entered.complete(Unit); delay(10_000); TrustedContext(Assurance.SERVER_VERIFIED, setOf("demo"), setOf("public")) })
        val evaluation = async { sdk.evaluate(request) }; entered.await(); sdk.close()
        check(evaluation.await().reason == Reason.CLOSED && f.provider.calls.get() == 0)
    }
    test("concurrent close callers both await durable cleanup") { f ->
        f.provider.delayMs = 1000; val sdk = f.sdk(); val work = async { sdk.generate(request) }
        while (f.provider.calls.get() == 0) yield()
        val first = async { sdk.close() }; val second = async { sdk.close() }
        first.await(); second.await(); denied(work.await(), Reason.CLOSED)
    }
    test("pressure denial prevents provider execution") { f ->
        val probe = object : RuntimeResourceProbe {
            override val samplingIntervalMs = 100L
            override suspend fun current() = ResourceState(Long.MAX_VALUE, 100)
            override suspend fun checkRuntimeResources(route: Route, limits: Limits) { throw EdgeException(Reason.RESOURCE_LIMIT) }
        }
        val sdk = f.sdk(resources = probe)
        denied(sdk.generate(request), Reason.RESOURCE_LIMIT); check(f.provider.calls.get() == 0); sdk.close()
    }
    test("memory drop during inference cancels without output delivery") { f ->
        val entered = CompletableDeferred<Unit>()
        val stopped = CompletableDeferred<Unit>()
        val low = java.util.concurrent.atomic.AtomicBoolean(false)
        val provider = HostLocalProvider("runtime", "model", LocalRuntime { _, _, sink ->
            sink.append("buffered sensitive response"); entered.complete(Unit)
            try { delay(10_000); 1 } finally { stopped.complete(Unit) }
        })
        val sdk = f.sdk(policy(limits = Limits(minAvailableMemoryBytes = 100)), providers = mapOf("runtime" to provider),
            resources = ResourceProbe { ResourceState(if (low.get()) 1 else Long.MAX_VALUE, 100) })
        val result = async { sdk.generate(request) }; entered.await(); low.set(true)
        denied(withTimeout(2000) { result.await() }, Reason.RESOURCE_LIMIT); check(stopped.isCompleted); sdk.close()
    }
    test("runtime telemetry failure during inference cancels and is sanitized") { f ->
        val pressured = java.util.concurrent.atomic.AtomicBoolean(false)
        val probe = object : RuntimeResourceProbe {
            override val samplingIntervalMs = 100L
            override suspend fun current() = ResourceState(Long.MAX_VALUE, 100)
            override suspend fun checkRuntimeResources(route: Route, limits: Limits) { if (pressured.get()) error("sensitive telemetry details") }
        }
        f.provider.delayMs = 10_000
        val sdk = f.sdk(resources = probe); val result = async { sdk.generate(request) }
        while (f.provider.calls.get() == 0) delay(5)
        pressured.set(true); denied(withTimeout(2000) { result.await() }, Reason.RESOURCE_LIMIT); sdk.close()
    }
    test("invalid pressure sampling interval fails before inference") { f ->
        val probe = object : RuntimeResourceProbe {
            override val samplingIntervalMs = 0L
            override suspend fun current() = ResourceState(Long.MAX_VALUE, 100)
            override suspend fun checkRuntimeResources(route: Route, limits: Limits) = Unit
        }
        val sdk = f.sdk(resources = probe); denied(sdk.generate(request), Reason.CONFIG_INVALID)
        check(f.provider.calls.get() == 0); sdk.close()
    }
    test("resource monitor is removed after completion") { f ->
        val samples = AtomicInteger()
        val probe = object : RuntimeResourceProbe {
            override val samplingIntervalMs = 100L
            override suspend fun current(): ResourceState { samples.incrementAndGet(); return ResourceState(Long.MAX_VALUE, 100) }
            override suspend fun checkRuntimeResources(route: Route, limits: Limits) = Unit
        }
        val sdk = f.sdk(resources = probe); check(sdk.generate(request) is Completion.Approved)
        val count = samples.get(); delay(220); check(samples.get() == count); sdk.close()
    }
    test("caller UI thread never runs provider guards or resource probe") { f ->
        val ui = java.util.concurrent.Executors.newSingleThreadExecutor { action -> Thread(action, "sdk-test-ui") }.asCoroutineDispatcher()
        fun worker() { check(Thread.currentThread().name != "sdk-test-ui") }
        try {
            val provider = HostLocalProvider("runtime", "model", LocalRuntime { _, _, sink -> worker(); sink.append("approved"); 1 })
            val sdk = f.sdk(providers = mapOf("runtime" to provider),
                guards = mapOf("input" to ProbeGuard("input") { worker(); GuardDecision.Permit }, "output" to ProbeGuard("output") { worker(); GuardDecision.Permit }),
                resources = ResourceProbe { worker(); ResourceState(Long.MAX_VALUE, 100) })
            withContext(ui) { check(sdk.generate(request) is Completion.Approved); check(Thread.currentThread().name == "sdk-test-ui") }
            sdk.close()
        } finally { ui.close() }
    }
    test("required GPU telemetry cannot be replaced by unknown") { _ ->
        fails(Reason.RESOURCE_LIMIT) { AcceleratorResourceGuard.checkSample(null, null, 1000, 1000, 75.0, null, 1000) }
    }
    test("accelerator stale and future timestamps deny") { _ ->
        fails(Reason.RESOURCE_LIMIT) { AcceleratorResourceGuard.checkSample(0.0, null, 1, 10_000, 75.0, null, 1000) }
        fails(Reason.RESOURCE_LIMIT) { AcceleratorResourceGuard.checkSample(0.0, null, 10_001, 10_000, 75.0, null, 1000) }
    }
    test("accelerator malformed and excessive readings deny") { _ ->
        for (gpu in listOf(Double.NaN, Double.POSITIVE_INFINITY, -1.0, 101.0, 80.0)) {
            fails(Reason.RESOURCE_LIMIT) { AcceleratorResourceGuard.checkSample(gpu, null, 1000, 1000, 75.0, null, 1000) }
        }
        fails(Reason.RESOURCE_LIMIT) { AcceleratorResourceGuard.checkSample(null, 90.0, 1000, 1000, null, 75.0, 1000) }
    }
    test("fresh accelerator samples permit only configured budgets") { _ ->
        AcceleratorResourceGuard.checkSample(40.0, 30.0, 1000, 1100, 70.0, 60.0, 1000)
        AcceleratorResourceGuard.checkSample(40.0, null, 1000, 1100, 70.0, null, 1000)
    }
    test("probe-owned cancellation cannot silently stop monitoring") { f ->
        f.provider.delayMs = 10_000
        val sdk = f.sdk(resources = ResourceProbe {
            if (f.provider.calls.get() > 0) throw CancellationException("telemetry cancelled")
            ResourceState(Long.MAX_VALUE, 100)
        })
        val result = async { sdk.generate(request) }
        denied(withTimeout(2000) { result.await() }, Reason.RESOURCE_LIMIT); sdk.close()
    }
    println("PASS: $passed Android/JVM governance checks")
}
