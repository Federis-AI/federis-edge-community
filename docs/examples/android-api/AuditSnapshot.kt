package com.federis.edge.examples

import android.content.Context
import com.federis.edge.FederisEdge
import com.federis.edge.android.AndroidAuditSigningKeys
import java.security.PublicKey

/** Provision once during explicit enrollment. The external verifier must pin the returned public key independently. */
suspend fun enrollAuditKey(context: Context, namespace: String): PublicKey = AndroidAuditSigningKeys.provision(context, namespace)

/** A fresh verifier-generated 32-byte challenge is required. Transport/storage of the signed snapshot is host-owned. */
suspend fun exportAuditSnapshot(context: Context, edge: FederisEdge, namespace: String, scopeId: String,
                               challenge: ByteArray, independentlyEnrolledKey: PublicKey, consent: Boolean): ByteArray =
    edge.exportSignedAudit(consent, scopeId, challenge, independentlyEnrolledKey,
        AndroidAuditSigningKeys.signer(context, namespace, independentlyEnrolledKey))

