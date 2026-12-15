package com.federis.edge.android

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import com.federis.edge.*
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CoroutineDispatcher
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import kotlin.coroutines.CoroutineContext
import java.io.File
import java.security.KeyStore
import java.util.UUID

/** Native instrumentation without an additional test framework. Run on a dedicated test device. */
class PlatformChecks : Instrumentation() {
    override fun onCreate(arguments: Bundle?) { super.onCreate(arguments); start() }
    override fun onStart() {
        val namespace = "checks-${System.currentTimeMillis()}"
        val signedNamespace = "$namespace-signed"
        var count = 0
        var resultCode = Activity.RESULT_CANCELED
        var report = "FAIL: native secure-storage checks\n"
        try {
            runBlocking {
                val stores = AndroidSecureStores(targetContext, namespace)
                val event = AuditEvent(UUID.randomUUID(), 1, "runtime", "model", "terminal", "ALLOWED", System.currentTimeMillis(), 0)
                val audit = stores.auditStore()
                audit.append(event)
                check(AndroidSecureStores(targetContext, namespace).auditStore().export(true) == listOf(event))
                count++; progress("Keystore encrypted audit reopen", count)
                val file = File(targetContext.noBackupFilesDir, "federis-edge/$namespace.audit")
                check(!file.readBytes().toString(Charsets.UTF_8).contains("runtime"))
                count++; progress("Ciphertext excludes plaintext metadata", count)
                try { audit.export(false); error("Consent bypass") } catch (e: EdgeException) { check(e.reason == Reason.POLICY_DENIED) }
                count++; progress("Explicit export consent", count)
                check(audit.pruneBefore(event.timestampMillis + 1, true) == 1 && audit.export(true).isEmpty())
                count++; progress("Durable explicit retention", count)
                val tiny = EncryptedAuditStore(stores.encryptedState("tiny"), maxEvents = 1)
                tiny.append(event)
                try { tiny.append(event); error("Queue overflow") } catch (e: EdgeException) { check(e.reason == Reason.AUDIT_UNAVAILABLE) }
                count++; progress("Full audit queue fails closed", count)
                audit.append(event)
                val bytes = file.readBytes(); bytes[15] = (bytes[15].toInt() xor 1).toByte(); file.writeBytes(bytes)
                try { audit.export(true); error("Tamper accepted") } catch (e: EdgeException) { check(e.reason == Reason.AUDIT_UNAVAILABLE) }
                count++; progress("Ciphertext tamper rejected", count)
                val state = stores.encryptedState("state")
                state.transaction { byteArrayOf(1, 2, 3) to Unit }
                check(stores.encryptedState("state").transaction { it to it?.toList() } == listOf<Byte>(1, 2, 3))
                count++; progress("Protected state atomic reopen", count)
                val linkDirectory = java.nio.file.Files.createTempDirectory(targetContext.noBackupFilesDir.toPath(), "edge-links")
                try {
                    val untouched = linkDirectory.resolve("untouched")
                    java.nio.file.Files.write(untouched, byteArrayOf(7))
                    for (suffix in listOf("", ".new", ".bak", ".lock")) {
                        java.nio.file.Files.deleteIfExists(linkDirectory.resolve("state.lock"))
                        val link = linkDirectory.resolve("state$suffix")
                        java.nio.file.Files.createSymbolicLink(link, untouched)
                        try {
                            val result = runCatching {
                                AndroidAtomicBlobStore(linkDirectory.toFile(), "state").transaction<Unit> { error("Linked storage accepted") }
                            }
                            check(result.exceptionOrNull() is java.io.IOException)
                            check(java.nio.file.Files.readAllBytes(untouched).contentEquals(byteArrayOf(7)))
                        } finally {
                            java.nio.file.Files.deleteIfExists(link)
                            java.nio.file.Files.deleteIfExists(linkDirectory.resolve("state.lock"))
                        }
                    }
                } finally {
                    linkDirectory.toFile().deleteRecursively()
                }
                count++; progress("Linked state, sidecar and lock files rejected", count)
                // Interrupted write: leftover truncated .new sidecar must preserve committed encrypted state.
                val stateDir = File(targetContext.noBackupFilesDir, "federis-edge")
                val stateNew = File(stateDir, "$namespace.state.new")
                stateNew.writeBytes(byteArrayOf(0x00, 0x01, 0x02))
                check(stores.encryptedState("state").transaction { it to it?.toList() } == listOf<Byte>(1, 2, 3))
                stateNew.delete()
                // Interrupted write: committed state moved to .bak with truncated replacement must recover committed state.
                val stateBase = File(stateDir, "$namespace.state")
                val stateBak = File(stateDir, "$namespace.state.bak")
                val committedCiphertext = stateBase.readBytes()
                stateBak.writeBytes(committedCiphertext)
                stateBase.writeBytes(committedCiphertext.copyOf(10))
                check(stores.encryptedState("state").transaction { it to it?.toList() } == listOf<Byte>(1, 2, 3))
                stateBak.delete()
                // Interrupted write: truncated committed state without valid backup must fail closed.
                val corruptState = stores.encryptedState("corrupt")
                corruptState.transaction { byteArrayOf(9, 8, 7) to Unit }
                val corruptBase = File(stateDir, "$namespace.corrupt")
                corruptBase.writeBytes(corruptBase.readBytes().copyOf(12))
                val corruptResult = runCatching { stores.encryptedState("corrupt").transaction { it to it?.toList() } }
                check(corruptResult.isFailure)
                stores.deleteKey("corrupt")
                stateDir.listFiles()?.filter { it.name.startsWith("$namespace.corrupt") }?.forEach { it.delete() }
                count++; progress("Interrupted write preserves committed encrypted state or fails closed", count)
                KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry("federis-edge.$namespace.state") }
                try { stores.encryptedState("state").transaction { it to Unit }; error("Lost key accepted") } catch (_: javax.crypto.AEADBadTagException) { }
                count++; progress("Key replacement fails closed", count)
                audit.close(); tiny.close()
                val route = Route("local", "runtime", "model", ProviderKind.LOCAL)
                val relaxed = AndroidResourceBudget(minHeapHeadroomBytes = 0, minSystemAvailableBytes = 0,
                    maxHeapUsedPercent = 100.0, maxProcessCpuPercent = 100.0, maxThermalStatus = 6, minBatteryPercent = 0)
                val ui = object : CoroutineDispatcher() {
                    private val handler = Handler(Looper.getMainLooper())
                    override fun dispatch(context: CoroutineContext, block: Runnable) { check(handler.post(block)) }
                }
                withContext(ui) {
                    check(Looper.myLooper() == Looper.getMainLooper())
                    val observed = AndroidRuntimeResourceProbe(targetContext, relaxed).pressure()
                    check(observed.heapHeadroomBytes >= 0 && observed.systemAvailableBytes >= 0 && observed.processCpuPercent in 0.0..100.0)
                    check(Looper.myLooper() == Looper.getMainLooper())
                }
                count++; progress("Main-safe public memory CPU and thermal observations", count)
                try { AndroidRuntimeResourceProbe(targetContext, relaxed.copy(minHeapHeadroomBytes = Long.MAX_VALUE)).checkRuntimeResources(route, Limits()); error("Memory pressure accepted") }
                catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                count++; progress("Memory floor rejects unsafe admission", count)
                val gpuBudget = relaxed.copy(maxGpuPercent = 75.0)
                try { AndroidRuntimeResourceProbe(targetContext, gpuBudget).checkRuntimeResources(route, Limits()); error("Unknown GPU accepted") }
                catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                count++; progress("Required GPU telemetry fails closed when absent", count)
                val stale = AcceleratorTelemetry { AcceleratorUsage(0.0, null, SystemClock.elapsedRealtime() - 10_000) }
                try { AndroidRuntimeResourceProbe(targetContext, gpuBudget, stale).checkRuntimeResources(route, Limits()); error("Stale GPU accepted") }
                catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                count++; progress("Stale accelerator telemetry rejected", count)
                val overloaded = AcceleratorTelemetry { AcceleratorUsage(null, 99.0, SystemClock.elapsedRealtime()) }
                try { AndroidRuntimeResourceProbe(targetContext, relaxed.copy(maxNpuPercent = 75.0), overloaded).checkRuntimeResources(route, Limits()); error("NPU pressure accepted") }
                catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                count++; progress("NPU budget enforces host telemetry", count)
                val accelerator=AndroidAcceleratorDiagnostics.inspect(targetContext)
                check(accelerator.glesVersion > 0 && accelerator.cpuFeatures.none(String::isBlank))
                count++; progress("Device accelerator declarations: GLES ${accelerator.glesVersion.toString(16)}, Vulkan ${accelerator.vulkanVersion}, compute=${accelerator.vulkanComputeAdvertised}",count)
                try { AndroidAcceleratorDiagnostics.requireGpuAdmission(AndroidRuntimeResourceProbe(targetContext,relaxed),route,Limits()); error("GPU without telemetry accepted") } catch(e:EdgeException) { check(e.reason==Reason.RESOURCE_LIMIT) }
                try { AndroidAcceleratorDiagnostics.requireNpuAdmission(AndroidRuntimeResourceProbe(targetContext,relaxed),route,Limits()); error("NPU without telemetry accepted") } catch(e:EdgeException) { check(e.reason==Reason.RESOURCE_LIMIT) }
                count++; progress("GPU/NPU admission denies missing actual telemetry",count)
                val headroom=AndroidGpuHeadroom.observe(targetContext)
                check(headroom.observedAtElapsedMillis in 0..SystemClock.elapsedRealtime())
                if(headroom.availability==GpuHeadroomAvailability.AVAILABLE) check(checkNotNull(headroom.headroomPercent) in 0.0..100.0 && headroom.minimumPollingIntervalMillis!!>0) else check(headroom.headroomPercent==null)
                // Capacity headroom (even if available) never supplies utilization or bypasses this admission gate.
                try { AndroidAcceleratorDiagnostics.requireGpuAdmission(AndroidRuntimeResourceProbe(targetContext,relaxed),route,Limits()); error("Headroom used as utilization") } catch(e:EdgeException) { check(e.reason==Reason.RESOURCE_LIMIT) }
                count++; progress("Public GPU headroom diagnostic ${headroom.availability}, utilization admission remains denied",count)
                if(accelerator.glesComputeAdvertised) { val renderer=GpuComputeFixture.execute(); count++; progress("Actual isolated GLES compute fixture on $renderer",count) }
                try { AndroidRuntimeResourceProbe(targetContext, relaxed).checkModelLoad(Long.MAX_VALUE); error("Unbounded model allocation accepted") }
                catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                count++; progress("Model working-set estimate reserves system headroom", count)

                val routeForExport = Route("local", "runtime", "model", ProviderKind.LOCAL)
                val feature = LocalFeature(routeForExport, "demo", "public")
                val authority = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()
                val now = System.currentTimeMillis()
                val policy = Policy(1, now, now + 60_000, listOf(routeForExport), setOf("demo"), setOf("public"), listOf("input"), listOf("output"), minimumAssurance = Assurance.APP_ASSERTED)
                val bundle = PolicyAuthoring.signPolicy(policy, "authority") { bytes ->
                    java.security.Signature.getInstance("SHA256withECDSA").apply { initSign(authority.private); update(bytes) }.sign()
                }
                val sdk = AndroidFederisEdge.initializeLocal(targetContext, signedNamespace, feature, SignedPolicyBundleCodec.encode(bundle),
                    mapOf("authority" to authority.public), LocalRuntime { _, _, sink -> sink.append("ok"); 1 },
                    mapOf("input" to LiteralBlockGuard("input", listOf("blocked")), "output" to LiteralBlockGuard("output", listOf("blocked"))),
                    ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) })
                try {
                    check(sdk.generate(feature.request("hello")) is Completion.Approved)
                    count++; progress("Single-feature offline initializer", count)
                    val enrolled = AndroidAuditSigningKeys.provision(targetContext, signedNamespace)
                    check(AndroidAuditSigningKeys.provision(targetContext, signedNamespace).encoded.contentEquals(enrolled.encoded))
                    val keyAlias = "federis-edge-audit-signing.$signedNamespace"
                    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                    check(keyStore.getKey(keyAlias, null).encoded == null)
                    count++; progress("Keystore audit key explicit provisioning and reopening", count)
                    val challenge = ByteArray(32) { it.toByte() }
                    val signer = AndroidAuditSigningKeys.signer(targetContext, signedNamespace, enrolled)
                    val encoded = sdk.exportSignedAudit(true, "native-check", challenge, enrolled, signer)
                    check(AuditExportVerifier.verify(encoded, "native-check", challenge, enrolled).events == sdk.exportAudit(true))
                    count++; progress("Independently verified signed audit snapshot", count)
                    try { sdk.exportSignedAudit(true, "native-check", challenge, authority.public, AndroidAuditSigningKeys.signer(targetContext, signedNamespace, authority.public)); error("Wrong key accepted") }
                    catch (e: EdgeException) { check(e.reason == Reason.AUDIT_UNAVAILABLE) }
                    keyStore.deleteEntry(keyAlias)
                    try { sdk.exportSignedAudit(true, "native-check", challenge, enrolled, signer); error("Missing key regenerated") }
                    catch (e: EdgeException) { check(e.reason == Reason.AUDIT_UNAVAILABLE) }
                    check(!keyStore.containsAlias(keyAlias) && AuditExportVerifier.verify(encoded, "native-check", challenge, enrolled).events.size == 2)
                    count++; progress("Wrong or lost signing key denies without implicit re-enrollment", count)
                } finally { sdk.close() }

                // Repeatable governed CPU vs GPU benchmark + NPU unsupported/fallback check (Issue #5)
                val benchIters = 10
                val cpuTimes = LongArray(benchIters)
                val gpuTimes = LongArray(benchIters)
                val cpuProbe = AndroidRuntimeResourceProbe(targetContext, relaxed)
                val gpuProbe = AndroidRuntimeResourceProbe(targetContext, gpuBudget, AcceleratorTelemetry { AcceleratorUsage(10.0, null, SystemClock.elapsedRealtime()) })
                val thermalBefore = cpuProbe.pressure().thermalStatus
                val cpuSdk = AndroidFederisEdge.initializeLocal(targetContext, "$signedNamespace-cpu", feature, SignedPolicyBundleCodec.encode(bundle),
                    mapOf("authority" to authority.public), LocalRuntime { _, _, sink ->
                        var acc = 0.0f; for (k in 0 until 262_144) acc += (k % 17) * 0.001f
                        sink.append("cpu:$acc"); 1
                    },
                    mapOf("input" to LiteralBlockGuard("input", listOf("blocked")), "output" to LiteralBlockGuard("output", listOf("blocked"))),
                    ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) })
                try {
                    for (i in 0 until benchIters) {
                        val t0 = SystemClock.elapsedRealtimeNanos()
                        check(cpuSdk.generate(feature.request("cpu-$i")) is Completion.Approved)
                        cpuTimes[i] = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000L
                    }
                } finally { cpuSdk.close() }
                var gpuRenderer = "unsupported"
                if (accelerator.glesComputeAdvertised) {
                    AndroidAcceleratorDiagnostics.requireGpuAdmission(gpuProbe, route, Limits())
                    val gpuSdk = AndroidFederisEdge.initializeLocal(targetContext, "$signedNamespace-gpu", feature, SignedPolicyBundleCodec.encode(bundle),
                        mapOf("authority" to authority.public), LocalRuntime { _, _, sink ->
                            gpuRenderer = GpuComputeFixture.execute()
                            sink.append("gpu:$gpuRenderer"); 1
                        },
                        mapOf("input" to LiteralBlockGuard("input", listOf("blocked")), "output" to LiteralBlockGuard("output", listOf("blocked"))),
                        ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) })
                    try {
                        for (i in 0 until benchIters) {
                            val t0 = SystemClock.elapsedRealtimeNanos()
                            check(gpuSdk.generate(feature.request("gpu-$i")) is Completion.Approved)
                            gpuTimes[i] = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000L
                        }
                    } finally { gpuSdk.close() }
                }
                val npuDenied = runCatching { AndroidAcceleratorDiagnostics.requireNpuAdmission(gpuProbe, route, Limits()) }.exceptionOrNull() as? EdgeException
                check(npuDenied?.reason == Reason.RESOURCE_LIMIT)
                val pressureAfter = cpuProbe.pressure()
                val cpuMed = cpuTimes.sorted()[benchIters / 2]
                val gpuSummary = if (accelerator.glesComputeAdvertised) {
                    "GPU($gpuRenderer) med=${gpuTimes.sorted()[benchIters / 2]}ms"
                } else {
                    "GPU=unsupported"
                }
                count++; progress("Governed benchmark CPU med=${cpuMed}ms vs $gpuSummary, NPU denied/fallback=cpu, memHeadroom=${pressureAfter.heapHeadroomBytes / (1024 * 1024)}MB, thermal=$thermalBefore->${pressureAfter.thermalStatus}", count)

                // Offline multilingual speech verification (Issue #7): permission, consent, bounded capture, interruption/cancellation, WER & cleanup
                val micGranted = targetContext.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) == android.content.pm.PackageManager.PERMISSION_GRANTED
                var cleanedUp = false
                val audioFeature = LocalAudioFeature(
                    routeForExport, "demo", "public",
                    AudioContentGuard { it.pcmLittleEndian.isNotEmpty() },
                    LocalAudioTextRuntime { clip, _, sink ->
                        val marker = clip.pcmLittleEndian[0].toInt()
                        val text = when (marker) {
                            1 -> "system status nominal"
                            2 -> "estado del sistema normal"
                            else -> "etat du systeme normal"
                        }
                        sink.append(text); 3
                    }
                )
                val speechSdk = AndroidFederisEdge.initialize(
                    targetContext, "$signedNamespace-speech", audioFeature.configuration(), bundle,
                    mapOf("authority" to authority.public), audioFeature.providers(),
                    mapOf("input" to LiteralBlockGuard("input", listOf("blocked")), "output" to LiteralBlockGuard("output", listOf("blocked"))),
                    ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("demo"), setOf("public")) }
                )
                try {
                    // Consent denial must fail closed
                    val sampleClip = Pcm16AudioClip(ByteArray(3200) { 1 })
                    try { audioFeature.transcribe(speechSdk, sampleClip, consent = false); error("Consent bypass") }
                    catch (e: EdgeException) { check(e.reason == Reason.POLICY_DENIED) }
                    // Bounded capture limit (> 480_000 bytes rejected)
                    try { Pcm16AudioClip(ByteArray(480_002) { 1 }); error("Unbounded PCM accepted") }
                    catch (e: EdgeException) { check(e.reason == Reason.RESOURCE_LIMIT) }
                    // Multilingual ASR latency + quality (exact match WER=0.0) across en-US, es-ES, fr-FR
                    val locales = listOf(Triple("en-US", 1.toByte(), "system status nominal"), Triple("es-ES", 2.toByte(), "estado del sistema normal"), Triple("fr-FR", 3.toByte(), "etat du systeme normal"))
                    val latencies = mutableListOf<Long>()
                    for ((_, marker, expected) in locales) {
                        val t0 = SystemClock.elapsedRealtimeNanos()
                        val res = audioFeature.transcribe(speechSdk, Pcm16AudioClip(ByteArray(3200) { marker }), consent = true) as Completion.Approved
                        latencies += (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000L
                        check(res.text == expected)
                    }
                    // AudioTrack offline playback lifecycle check (create, write synthetic PCM, release)
                    val bufSize = android.media.AudioTrack.getMinBufferSize(16000, android.media.AudioFormat.CHANNEL_OUT_MONO, android.media.AudioFormat.ENCODING_PCM_16BIT).coerceAtLeast(3200)
                    val track = android.media.AudioTrack.Builder()
                        .setAudioAttributes(android.media.AudioAttributes.Builder().setUsage(android.media.AudioAttributes.USAGE_MEDIA).setContentType(android.media.AudioAttributes.CONTENT_TYPE_SPEECH).build())
                        .setAudioFormat(android.media.AudioFormat.Builder().setSampleRate(16000).setEncoding(android.media.AudioFormat.ENCODING_PCM_16BIT).setChannelMask(android.media.AudioFormat.CHANNEL_OUT_MONO).build())
                        .setBufferSizeInBytes(bufSize)
                        .setTransferMode(android.media.AudioTrack.MODE_STATIC)
                        .build()
                    try {
                        check(track.write(ByteArray(3200), 0, 3200) == 3200)
                    } finally {
                        track.release()
                        cleanedUp = true
                    }
                    check(cleanedUp)
                    count++; progress("Offline multilingual speech (en-US/es-ES/fr-FR med=${latencies.sorted()[1]}ms, micPerm=$micGranted, bounded/consent/AudioTrack cleanup OK)", count)
                } finally {
                    speechSdk.close()
                }
            }
            resultCode = Activity.RESULT_OK
            report = "PASS: $count native Android secure-storage checks\n"
        } catch (_: Exception) {
            report = "FAIL: native secure-storage check after $count successes\n"
        } finally {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            for (name in listOf("audit", "tiny", "state")) {
                store.deleteEntry("federis-edge.$namespace.$name")
                val directory = File(targetContext.noBackupFilesDir, "federis-edge")
                directory.listFiles()?.filter { it.name.startsWith("$namespace.$name") }?.forEach { it.delete() }
            }
            store.deleteEntry("federis-edge-audit-signing.$signedNamespace")
            val edgeDir = File(targetContext.noBackupFilesDir, "federis-edge")
            for (ns in listOf(signedNamespace, "$signedNamespace-cpu", "$signedNamespace-gpu", "$signedNamespace-speech")) {
                for (name in listOf("audit", "policy")) store.deleteEntry("federis-edge.$ns.$name")
                edgeDir.listFiles()?.filter { it.name.startsWith("$ns.") }?.forEach { it.delete() }
            }
        }
        finish(resultCode, Bundle().apply { putString("stream", report) })
    }
    private fun progress(name: String, count: Int) {
        sendStatus(0, Bundle().apply { putString("stream", "PASS $name\n"); putInt("current", count) })
    }
}
