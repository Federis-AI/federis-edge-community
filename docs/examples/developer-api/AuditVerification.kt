package com.federis.edge.examples

import com.federis.edge.AuditExportVerifier
import com.federis.edge.VerifiedAuditSnapshot
import java.security.PublicKey

/** Can run on an independent JVM; never accept a key or expected challenge from the untrusted envelope. */
fun verifyAuditSnapshot(wire: ByteArray, expectedScopeId: String, issuedChallenge: ByteArray,
                        pinnedDeviceKey: PublicKey): VerifiedAuditSnapshot =
    AuditExportVerifier.verify(wire, expectedScopeId, issuedChallenge, pinnedDeviceKey)
