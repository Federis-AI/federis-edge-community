package com.federis.edge

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.util.Base64

/** Host signer may use a backend authority or an explicitly selected development key. */
fun interface PolicyPayloadSigner { fun sign(payload: ByteArray): ByteArray }

/** Creates canonical immutable drafts; creation/signing alone never activates or authorizes execution. */
object PolicyAuthoring {
    fun createPolicy(draft: Policy): Policy = PolicyCodec.decode(PolicyCodec.encode(draft))
    fun signPolicy(draft: Policy, keyId: String, signer: PolicyPayloadSigner): SignedPolicyBundle {
        if (!validId(keyId)) deny(Reason.POLICY_INVALID)
        val payload = PolicyCodec.encode(createPolicy(draft))
        val signature = try { signer.sign(payload.copyOf()) } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
        return SignedPolicyBundle(keyId, payload, signature)
    }
}

/** Immutable literal rule. Its full SHA-256 identity binds rule contents to signed policy guard IDs. */
class GuardrailDefinition internal constructor(bytes: ByteArray, private val implementation: (String) -> Guardrail) {
    private val bytes = bytes.copyOf()
    val id: String = "guard." + Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))
    fun createGuard(): Guardrail = AuthoredGuardrail(this, implementation(id))
    internal fun encoded(): ByteArray = bytes.copyOf()
}
internal class AuthoredGuardrail(val definition: GuardrailDefinition, private val delegate: Guardrail) : Guardrail {
    override val id = definition.id
    override suspend fun inspect(text: String, context: TrustedContext): GuardDecision = delegate.inspect(text, context)
}

/** Bounded authoring API. Literal rules do not establish universal PII, injection or safety coverage. */
object GuardrailAuthoring {
    private const val MAGIC = 0x46454731
    private const val MAX_BYTES = 131_072
    fun block(terms: Collection<String>, ignoreCase: Boolean = true): GuardrailDefinition {
        if (terms.size !in 1..128) deny(Reason.CONFIG_INVALID)
        val copied = terms.distinct().sorted()
        try { LiteralBlockGuard("validation", copied, ignoreCase) } catch (_: Exception) { deny(Reason.CONFIG_INVALID) }
        val bytes = encode { out ->
            out.writeInt(0); out.writeBoolean(ignoreCase); out.writeInt(copied.size); copied.forEach(out::writeUTF)
        }
        return GuardrailDefinition(bytes) { LiteralBlockGuard(it, copied, ignoreCase) }
    }
    fun redact(replacements: Map<String, String>): GuardrailDefinition {
        val copied = replacements.toMap()
        try { LiteralRedactionGuard("validation", copied) } catch (_: Exception) { deny(Reason.CONFIG_INVALID) }
        val bytes = encode { out ->
            out.writeInt(1); out.writeInt(copied.size); copied.forEach { (source, replacement) -> out.writeUTF(source); out.writeUTF(replacement) }
        }
        return GuardrailDefinition(bytes) { LiteralRedactionGuard(it, copied) }
    }
    fun encode(definition: GuardrailDefinition): ByteArray = definition.encoded()
    fun decode(bytes: ByteArray): GuardrailDefinition {
        if (bytes.size !in 1..MAX_BYTES) deny(Reason.CONFIG_INVALID)
        try {
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                if (input.readInt() != MAGIC) deny(Reason.CONFIG_INVALID)
                fun count(): Int = input.readInt().also { if (it !in 1..128) deny(Reason.CONFIG_INVALID) }
                val definition = when (input.readInt()) {
                    0 -> { val ignoreCase = input.readBoolean(); block(List(count()) { input.readUTF() }, ignoreCase) }
                    1 -> {
                        val pairs = List(count()) { input.readUTF() to input.readUTF() }
                        if (pairs.map { it.first }.distinct().size != pairs.size) deny(Reason.CONFIG_INVALID)
                        redact(pairs.toMap())
                    }
                    else -> deny(Reason.CONFIG_INVALID)
                }
                if (input.available() != 0 || !definition.encoded().contentEquals(bytes)) deny(Reason.CONFIG_INVALID)
                definition
            }
        } catch (e: EdgeException) { throw e } catch (_: Exception) { deny(Reason.CONFIG_INVALID) }
    }
    private fun encode(body: (DataOutputStream) -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { it.writeInt(MAGIC); body(it) }
        return bytes.toByteArray().also { if (it.size > MAX_BYTES) deny(Reason.CONFIG_INVALID) }
    }
}
